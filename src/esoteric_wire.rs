//! Esoteric Enterprise Wire Protocol Bridge:
//! - **UN/EDIFACT D.96A** (`UNA:+.?'UNB+UNOA:1...UNT+<count>+1'UNZ+1+1999'`)
//! - **HL7 v2.3 MLLP** (`0x0B` + `MSH|^~\&|...` + `ZMY|...` + `0x1C 0x0D`)
//! - **ISO 8583 Financial Bitmap Frame** (`0100` MTI + 64-bit hex Primary Bitmap `7020000000810000` + LLVAR/LLLVAR)
//! - **W3C Semantic Web 3.0 OWL 2 DL / RDF-XML** (`http://www.w3.org/2002/07/owl#` with `owl:Ontology` & `owl:Restriction`)
//! - **SAP R/3 IDoc Flat File** (`EDI_DC40` exact 524-byte control record + `EDI_DD40` exact 1,063-byte `SDATA` records)
//!
//! Zero external dependencies (`std` only). Strictly validates framing, release escaping,
//! segment counts, MLLP control bytes, 64-bit ISO 8583 bitmaps, W3C OWL 2 DL restrictions,
//! and exact SAP IDoc fixed record widths, returning catalog errors `E-4501`..`E-4505`.

use crate::broken_json::{emit_standard_json, parse_standard_json, JsonValue};
use crate::crypto::hex_encode_upper;
use crate::soap_xmldsig::xml_escape;

/// Supported esoteric wire protocols for `/cgi-bin/EsotericBridge.asmx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EsotericProtocol {
    Edifact,
    Hl7Mllp,
    Iso8583,
    Owl2RdfXml,
    SapIdoc,
    SputnikNip16,
    AbapVb6,
    Mumps,
    X500,
    GsmSms,
    Nmt450,
}

impl EsotericProtocol {
    pub fn from_str_param(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "edifact" | "un-edifact" | "d96a" => Some(Self::Edifact),
            "hl7" | "hl7v2" | "hl7-mllp" | "mllp" => Some(Self::Hl7Mllp),
            "iso8583" | "iso-8583" | "bcd" => Some(Self::Iso8583),
            "owl" | "owl2" | "rdf" | "web3" | "semantic" => Some(Self::Owl2RdfXml),
            "sap-idoc" | "idoc" | "sap" | "edi_dc40" => Some(Self::SapIdoc),
            "sputnik" | "ps1" | "nip16" | "soviet" | "okb1" => Some(Self::SputnikNip16),
            "abap-vb" | "abap" | "vb6" | "vba" | "visual-basic" => Some(Self::AbapVb6),
            "mumps" | "m" | "vista" | "gtm" => Some(Self::Mumps),
            "x500" | "x.500" | "dap" | "directory" => Some(Self::X500),
            "gsm" | "sms" | "3gpp" => Some(Self::GsmSms),
            "nmt" | "nmt450" => Some(Self::Nmt450),
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Edifact => "UN/EDIFACT-D.96A",
            Self::Hl7Mllp => "HL7-v2.3-MLLP",
            Self::Iso8583 => "ISO-8583-1987-BITMAP",
            Self::Owl2RdfXml => "W3C-OWL2-RDF-XML",
            Self::SapIdoc => "SAP-R3-IDOC-46C",
            Self::SputnikNip16 => "SPUTNIK-PS1-NIP16-20MHZ",
            Self::AbapVb6 => "ABAP-VB6-COMPAT-46C",
            Self::Mumps => "MUMPS-ANSI-X11.1-GLOBALS",
            Self::X500 => "X500-DAP-DIRECTORY-ENTRY",
            Self::GsmSms => "GSM-03.40-SMS-PDU",
            Self::Nmt450 => "NMT-450-DTMF-DATACALL",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Edifact => "application/EDIFACT; charset=\"us-ascii\"",
            Self::Hl7Mllp => "application/x-hl7-mllp; version=\"2.3\"",
            Self::Iso8583 => "application/x-iso8583-bitmap; mti=\"0100\"",
            Self::Owl2RdfXml => "application/rdf+xml; charset=\"utf-8\"",
            Self::SapIdoc => "application/x-sap-idoc-flat; rel=\"46C\"",
            Self::SputnikNip16 => "application/x-sputnik-nip16; freq=\"20.005MHz\"",
            Self::AbapVb6 => "text/x-vb6-bas; charset=\"windows-1252\"; abap=\"46C\"",
            Self::Mumps => "text/x-mumps-routine; charset=\"us-ascii\"; standard=\"X11.1-1995\"",
            Self::X500 => "application/x-x500-directory-entry; encoding=\"DER\"",
            Self::GsmSms => "application/x-gsm-at-session; pdu=\"03.40\"",
            Self::Nmt450 => "text/x-nmt450-call; band=\"450MHz\"",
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
            format!(
                "Expected UNT message trailer before UNZ, got '{}'.",
                unt_seg
            ),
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
            format!(
                "Malformed UNT trailer '{}': expected UNT+<count>+<ref>.",
                unt_seg
            ),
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
            format!(
                "Invalid ISO 8583 MTI '{}': must be 4 ASCII digits (e.g. 0100).",
                mti
            ),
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

// ============================================================================
// 4. W3C Web 3.0 — OWL 2 DL / RDF-XML Ontology Engine (Catalog E-4504)
// ============================================================================

fn xsd_datatype_for(v: &JsonValue) -> &'static str {
    match v {
        JsonValue::Null => "xsd:nil",
        JsonValue::Bool(_) => "xsd:boolean",
        JsonValue::Int(_) => "xsd:integer",
        JsonValue::Float(_) => "xsd:decimal",
        JsonValue::String(_) => "xsd:string",
        JsonValue::Array(_) | JsonValue::Object(_) => "rdf:JSON",
    }
}

fn xml_unescape_basic(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

/// Encode a `JsonValue` into authentic W3C Semantic Web 3.0 OWL 2 DL (`http://www.w3.org/2002/07/owl#`)
/// serialized as RDF/XML with `owl:Ontology`, `owl:Class`, `owl:Restriction`, and `owl:NamedIndividual`.
pub fn encode_owl2_rdf_xml(val: &JsonValue) -> String {
    let mut fields_xml = String::new();
    match val {
        JsonValue::Object(entries) => {
            for (idx, (k, v)) in entries.iter().enumerate() {
                let raw = emit_standard_json(v);
                fields_xml.push_str(&format!(
                    "    <myst:hasBureaucraticField>\n\
      <owl:NamedIndividual rdf:about=\"#Field_{idx}\">\n\
        <rdf:type rdf:resource=\"#TypedAssertion\"/>\n\
        <myst:predicateName>{k}</myst:predicateName>\n\
        <myst:xsdDatatype>{dt}</myst:xsdDatatype>\n\
        <myst:lexicalValue rdf:datatype=\"http://www.w3.org/2001/XMLSchema#string\">{val}</myst:lexicalValue>\n\
      </owl:NamedIndividual>\n\
    </myst:hasBureaucraticField>\n",
                    idx = idx + 1,
                    k = xml_escape(k),
                    dt = xsd_datatype_for(v),
                    val = xml_escape(&raw)
                ));
            }
        }
        other => {
            let raw = emit_standard_json(other);
            fields_xml.push_str(&format!(
                "    <myst:hasBureaucraticField>\n\
      <owl:NamedIndividual rdf:about=\"#Field_1\">\n\
        <rdf:type rdf:resource=\"#TypedAssertion\"/>\n\
        <myst:predicateName>__root__</myst:predicateName>\n\
        <myst:xsdDatatype>{dt}</myst:xsdDatatype>\n\
        <myst:lexicalValue rdf:datatype=\"http://www.w3.org/2001/XMLSchema#string\">{val}</myst:lexicalValue>\n\
      </owl:NamedIndividual>\n\
    </myst:hasBureaucraticField>\n",
                dt = xsd_datatype_for(other),
                val = xml_escape(&raw)
            ));
        }
    }

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<rdf:RDF\n\
    xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"\n\
    xmlns:rdfs=\"http://www.w3.org/2000/01/rdf-schema#\"\n\
    xmlns:owl=\"http://www.w3.org/2002/07/owl#\"\n\
    xmlns:xsd=\"http://www.w3.org/2001/XMLSchema#\"\n\
    xmlns:myst=\"http://api-mystifier.corp/ontology/1999#\"\n\
    xml:base=\"http://api-mystifier.corp/ontology/1999#\">\n\
  <owl:Ontology rdf:about=\"http://api-mystifier.corp/ontology/1999\">\n\
    <owl:versionInfo>OWL2-DL-1999.4</owl:versionInfo>\n\
    <rdfs:comment>True W3C Web 3.0 Semantic Enterprise Payload (OWL 2 DL, Not Blockchain)</rdfs:comment>\n\
  </owl:Ontology>\n\
  <owl:Class rdf:about=\"#TypedAssertion\"/>\n\
  <owl:Class rdf:about=\"#EnterprisePayload\">\n\
    <rdfs:subClassOf>\n\
      <owl:Restriction>\n\
        <owl:onProperty rdf:resource=\"#hasBureaucraticField\"/>\n\
        <owl:minQualifiedCardinality rdf:datatype=\"http://www.w3.org/2001/XMLSchema#nonNegativeInteger\">1</owl:minQualifiedCardinality>\n\
        <owl:onClass rdf:resource=\"#TypedAssertion\"/>\n\
      </owl:Restriction>\n\
    </rdfs:subClassOf>\n\
  </owl:Class>\n\
  <owl:NamedIndividual rdf:about=\"#PayloadInstance\">\n\
    <rdf:type rdf:resource=\"#EnterprisePayload\"/>\n\
{fields}\
  </owl:NamedIndividual>\n\
</rdf:RDF>\n",
        fields = fields_xml
    )
}

/// Strictly decode and validate a W3C OWL 2 DL RDF/XML document into a `JsonValue`.
pub fn decode_owl2_rdf_xml(input: &str) -> Result<JsonValue, (&'static str, String)> {
    let s = input.trim();
    if !s.contains("http://www.w3.org/2002/07/owl#") {
        let lower = s.to_ascii_lowercase();
        if lower.contains("ethereum") || lower.contains("solidity") || lower.contains("wallet") {
            return Err((
                "E-4504",
                "Cryptocurrency/blockchain payload rejected! API Mystifier strictly enforces Tim Berners-Lee's W3C Web 3.0 Semantic Web (xmlns:owl=\"http://www.w3.org/2002/07/owl#\").".to_string(),
            ));
        }
        return Err((
            "E-4504",
            "Missing mandatory W3C OWL 2 namespace URI 'http://www.w3.org/2002/07/owl#'."
                .to_string(),
        ));
    }
    if !s.contains("http://www.w3.org/1999/02/22-rdf-syntax-ns#") || !s.contains("<rdf:RDF") {
        return Err((
            "E-4504",
            "Missing mandatory RDF/XML root <rdf:RDF> and namespace 'http://www.w3.org/1999/02/22-rdf-syntax-ns#'.".to_string(),
        ));
    }
    if !s.contains("<owl:Ontology") || !s.contains("<owl:Restriction>") {
        return Err((
            "E-4504",
            "OWL 2 DL document must declare both <owl:Ontology> and an <owl:Restriction> cardinality axiom.".to_string(),
        ));
    }
    if !s.contains("<owl:NamedIndividual rdf:about=\"#PayloadInstance\">") {
        return Err((
            "E-4504",
            "Missing <owl:NamedIndividual rdf:about=\"#PayloadInstance\"> instance graph."
                .to_string(),
        ));
    }

    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    let mut cursor = s;
    while let Some(start) = cursor.find("<myst:predicateName>") {
        let after_name_open = &cursor[start + "<myst:predicateName>".len()..];
        let name_end = after_name_open
            .find("</myst:predicateName>")
            .ok_or_else(|| {
                (
                    "E-4504",
                    "Unterminated <myst:predicateName> element in OWL 2 RDF/XML.".to_string(),
                )
            })?;
        let key = xml_unescape_basic(&after_name_open[..name_end]);
        let after_name = &after_name_open[name_end + "</myst:predicateName>".len()..];

        let val_tag_start = after_name.find("<myst:lexicalValue").ok_or_else(|| {
            (
                "E-4504",
                format!("Missing <myst:lexicalValue> for OWL predicate '{}'.", key),
            )
        })?;
        let from_val_tag = &after_name[val_tag_start..];
        let gt_pos = from_val_tag.find('>').ok_or_else(|| {
            (
                "E-4504",
                "Malformed <myst:lexicalValue> opening tag.".to_string(),
            )
        })?;
        let after_val_open = &from_val_tag[gt_pos + 1..];
        let val_end = after_val_open.find("</myst:lexicalValue>").ok_or_else(|| {
            (
                "E-4504",
                format!(
                    "Unterminated <myst:lexicalValue> for OWL predicate '{}'.",
                    key
                ),
            )
        })?;
        let raw_val = xml_unescape_basic(&after_val_open[..val_end]);
        let parsed = parse_standard_json(&raw_val).unwrap_or(JsonValue::String(raw_val));
        entries.push((key, parsed));
        cursor = &after_val_open[val_end + "</myst:lexicalValue>".len()..];
    }

    if entries.is_empty() {
        return Err((
            "E-4504",
            "OWL 2 PayloadInstance violated minQualifiedCardinality=1: zero <myst:predicateName> assertions found.".to_string(),
        ));
    }
    if entries.len() == 1 && entries[0].0 == "__root__" {
        return Ok(entries.remove(0).1);
    }
    Ok(JsonValue::Object(entries))
}

// ============================================================================
// 5. SAP R/3 IDoc Flat File (EDI_DC40 524B + EDI_DD40 1,063B) (Catalog E-4505)
// ============================================================================

/// Exact byte width of an SAP R/3 4.x `EDI_DC40` Control Record.
pub const SAP_IDOC_DC40_LEN: usize = 524;
/// Exact byte width of an SAP R/3 4.x `EDI_DD40` Data Record (63B header + 1,000B `SDATA`).
pub const SAP_IDOC_DD40_LEN: usize = 1063;
const SAP_IDOC_SDATA_LEN: usize = 1000;

fn pad_right_ascii(s: &str, width: usize) -> Result<String, (&'static str, String)> {
    if s.len() > width {
        return Err((
            "E-4505",
            format!(
                "SAP IDoc fixed-width field overflow: '{}' is {} bytes (max {} bytes).",
                s,
                s.len(),
                width
            ),
        ));
    }
    let mut out = String::with_capacity(width);
    out.push_str(s);
    for _ in 0..(width - s.len()) {
        out.push(' ');
    }
    Ok(out)
}

/// Encode a `JsonValue` into an authentic SAP R/3 4.6C flat-file IDoc:
/// - Line 1: `EDI_DC40` Control Record (exact **524 bytes**)
/// - Lines 2..N: `EDI_DD40` Data Records (exact **1,063 bytes** each: 63B header + 1,000B `SDATA`)
pub fn encode_sap_idoc(val: &JsonValue) -> Result<String, (&'static str, String)> {
    let mut dc40 = String::with_capacity(SAP_IDOC_DC40_LEN);
    dc40.push_str(&pad_right_ascii("EDI_DC40", 10)?);
    dc40.push_str("800"); // MANDT (SAP IDES Client 800)
    dc40.push_str("0000000000001999"); // DOCNUM (16)
    dc40.push_str("46C "); // DOCREL (4)
    dc40.push_str("30"); // STATUS (2)
    dc40.push('2'); // DIRECT (1: Inbound)
    dc40.push('2'); // OUTMOD (1)
    dc40.push_str("  "); // EXPRSS (2)
    dc40.push_str(&pad_right_ascii("ZMYST_ORDERS05", 30)?); // IDOCTYP (30)
    dc40.push_str(&pad_right_ascii("ZMYST_EXT99", 30)?); // CIMTYP (30)
    dc40.push_str(&pad_right_ascii("ORDERS", 30)?); // MESTYP (30)
    dc40.push_str(&pad_right_ascii("LS", 10)?); // SNDPRT (10)
    dc40.push_str(&pad_right_ascii("MYSTIFIER", 10)?); // SNDPRN (10)
    dc40.push_str(&pad_right_ascii("LS", 10)?); // RCVPRT (10)
    dc40.push_str(&pad_right_ascii("SAPIDES800", 10)?); // RCVPRN (10)
    while dc40.len() < SAP_IDOC_DC40_LEN {
        dc40.push(' ');
    }

    let mut lines: Vec<String> = vec![dc40];
    let mut pairs: Vec<(String, String)> = Vec::new();
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                pairs.push((k.clone(), emit_standard_json(v)));
            }
        }
        other => {
            pairs.push(("__root__".to_string(), emit_standard_json(other)));
        }
    }

    for (idx, (k, raw)) in pairs.iter().enumerate() {
        let mut dd40 = String::with_capacity(SAP_IDOC_DD40_LEN);
        dd40.push_str(&pad_right_ascii("Z1MYST_FIELD", 30)?); // SEGNAM (30)
        dd40.push_str("800"); // MANDT (3)
        dd40.push_str("0000000000001999"); // DOCNUM (16)
        dd40.push_str(&format!("{:06}", idx + 1)); // SEGNUM (6)
        dd40.push_str("000000"); // PSGNUM (6)
        dd40.push_str("01"); // HLEVEL (2) -> total header = 63 bytes

        // SDATA (1,000 bytes): 32B FIELDNAME + 4B VAL_LEN + 964B FIELDVAL
        if raw.len() > SAP_IDOC_SDATA_LEN - 36 {
            return Err((
                "E-4505",
                format!(
                    "SAP IDoc EDI_DD40 SDATA overflow for field '{}': {} bytes exceeds 964-byte segment payload limit.",
                    k,
                    raw.len()
                ),
            ));
        }
        let mut sdata = String::with_capacity(SAP_IDOC_SDATA_LEN);
        sdata.push_str(&pad_right_ascii(k, 32)?);
        sdata.push_str(&format!("{:04}", raw.len()));
        sdata.push_str(raw);
        while sdata.len() < SAP_IDOC_SDATA_LEN {
            sdata.push(' ');
        }
        dd40.push_str(&sdata);
        lines.push(dd40);
    }

    Ok(lines.join("\n"))
}

/// Strictly decode and validate an SAP R/3 flat-file IDoc (`EDI_DC40` 524B + `EDI_DD40` 1,063B).
pub fn decode_sap_idoc(input: &str) -> Result<JsonValue, (&'static str, String)> {
    let mut lines: Vec<&str> = input
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    if lines.len() < 2 {
        return Err((
            "E-4505",
            "SAP IDoc flat file requires an EDI_DC40 control line (524B) plus at least one EDI_DD40 data record (1,063B).".to_string(),
        ));
    }

    let dc40 = lines[0];
    if !dc40.starts_with("EDI_DC40  ") {
        return Err((
            "E-4505",
            "SAP IDoc line 1 must begin with 10-byte TABNAM 'EDI_DC40  '.".to_string(),
        ));
    }
    if dc40.len() != SAP_IDOC_DC40_LEN {
        return Err((
            "E-4505",
            format!(
                "SAP EDI_DC40 control record byte-width violation: expected exact {} bytes, got {} bytes.",
                SAP_IDOC_DC40_LEN,
                dc40.len()
            ),
        ));
    }

    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    for (i, line) in lines[1..].iter().enumerate() {
        if line.len() != SAP_IDOC_DD40_LEN {
            return Err((
                "E-4505",
                format!(
                    "SAP EDI_DD40 data record #{} byte-width violation: expected exact {} bytes (63B header + 1,000B SDATA), got {} bytes.",
                    i + 1,
                    SAP_IDOC_DD40_LEN,
                    line.len()
                ),
            ));
        }
        let b = line.as_bytes();
        if !b[..63].is_ascii() {
            return Err((
                "E-4505",
                format!(
                    "SAP EDI_DD40 record #{} 63-byte metadata header must be pure ASCII.",
                    i + 1
                ),
            ));
        }
        let segnam = &line[..30].trim_end();
        if *segnam != "Z1MYST_FIELD" {
            return Err((
                "E-4505",
                format!(
                    "Unsupported SAP IDoc segment '{}' on record #{}: expected 'Z1MYST_FIELD'.",
                    segnam,
                    i + 1
                ),
            ));
        }
        let sdata = &b[63..];
        if !sdata[..36].is_ascii() {
            return Err((
                "E-4505",
                format!(
                    "SAP EDI_DD40 record #{} SDATA field header (bytes 0..36) must be ASCII.",
                    i + 1
                ),
            ));
        }
        let key = std::str::from_utf8(&sdata[..32])
            .unwrap()
            .trim_end()
            .to_string();
        let len_str = std::str::from_utf8(&sdata[32..36]).unwrap();
        let val_len: usize = len_str.parse().map_err(|_| {
            (
                "E-4505",
                format!(
                    "Invalid 4-digit SDATA value length '{}' on record #{}.",
                    len_str,
                    i + 1
                ),
            )
        })?;
        if 36 + val_len > sdata.len() {
            return Err((
                "E-4505",
                format!(
                    "SAP SDATA length {} exceeds 964-byte payload area on record #{}.",
                    val_len,
                    i + 1
                ),
            ));
        }
        let raw_val = std::str::from_utf8(&sdata[36..36 + val_len]).map_err(|_| {
            (
                "E-4505",
                format!("SAP SDATA payload on record #{} is not valid UTF-8.", i + 1),
            )
        })?;
        let parsed =
            parse_standard_json(raw_val).unwrap_or_else(|_| JsonValue::String(raw_val.to_string()));
        entries.push((key, parsed));
    }

    if entries.len() == 1 && entries[0].0 == "__root__" {
        return Ok(entries.remove(0).1);
    }
    Ok(JsonValue::Object(entries))
}

// ============================================================================
// 6. Soviet Satellite Groundstation NIP-16 & Sputnik-1 (PS-1) Telemetry (E-4506)
// ============================================================================

/// Compute authentic CRC-16-CCITT (polynomial 0x1021, init 0xFFFF) for NIP-16 groundstation frames.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn hex_decode_strict(s: &str) -> Result<Vec<u8>, (&'static str, String)> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err((
            "E-4506",
            format!("Sputnik TELEM hex payload has odd length ({}).", b.len()),
        ));
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for chunk in b.chunks_exact(2) {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| ("E-4506", "Non-ASCII byte in Sputnik TELEM hex.".to_string()))?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| {
            (
                "E-4506",
                format!("Invalid hex byte '{}' in Sputnik TELEM.", pair),
            )
        })?;
        out.push(val);
    }
    Ok(out)
}

/// Encode a `JsonValue` into a Soviet NIP-16 Yevpatoria / Sputnik-1 (PS-1) 20.005 MHz / 40.002 MHz
/// pulse-width telemetry frame with CRC-16-CCITT checksum and `END:OKB1` terminator.
pub fn encode_sputnik_nip16(val: &JsonValue) -> String {
    let json = emit_standard_json(val);
    let hex = hex_encode_upper(json.as_bytes());
    let crc = crc16_ccitt(json.as_bytes());
    format!(
        "PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:{}|CRC16:{:04X}|END:OKB1",
        hex, crc
    )
}

/// Strictly decode and validate a Sputnik-1 / Soviet NIP-16 telemetry frame (catalog `E-4506`).
pub fn decode_sputnik_nip16(input: &str) -> Result<JsonValue, (&'static str, String)> {
    let s = input.trim();
    let prefix = "PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|";
    if !s.starts_with(prefix) {
        return Err((
            "E-4506",
            "Missing mandatory Sputnik-1 / NIP-16 carrier header 'PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|'.".to_string(),
        ));
    }
    if !s.ends_with("|END:OKB1") {
        return Err((
            "E-4506",
            "Missing mandatory Korolev OKB-1 telemetry terminator '|END:OKB1'.".to_string(),
        ));
    }
    let parts: Vec<&str> = s.split('|').collect();
    if parts.len() != 8 {
        return Err((
            "E-4506",
            format!(
                "Expected 8 pipe-delimited NIP-16 telemetry fields, got {}.",
                parts.len()
            ),
        ));
    }
    if !parts[4].starts_with("BEEP:") || !parts[4].contains("0.3s") {
        return Err((
            "E-4506",
            format!(
                "Invalid Sputnik-1 pulse-width telemetry cadence '{}' (require 0.3s BEEP pulses).",
                parts[4]
            ),
        ));
    }
    let telem_hex = parts[5].strip_prefix("TELEM:").ok_or_else(|| {
        (
            "E-4506",
            format!("Missing TELEM:<HEX> field (got '{}').", parts[5]),
        )
    })?;
    let crc_hex = parts[6].strip_prefix("CRC16:").ok_or_else(|| {
        (
            "E-4506",
            format!("Missing CRC16:<4HEX> field (got '{}').", parts[6]),
        )
    })?;
    let declared_crc = u16::from_str_radix(crc_hex, 16).map_err(|_| {
        (
            "E-4506",
            format!("Malformed CRC-16-CCITT hex '{}'.", crc_hex),
        )
    })?;

    let payload_bytes = hex_decode_strict(telem_hex)?;
    let actual_crc = crc16_ccitt(&payload_bytes);
    if declared_crc != actual_crc {
        return Err((
            "E-4506",
            format!(
                "Sputnik NIP-16 CRC-16-CCITT mismatch: declared {:04X}, actual {:04X} (ionospheric Doppler corruption).",
                declared_crc, actual_crc
            ),
        ));
    }
    let json_str = std::str::from_utf8(&payload_bytes).map_err(|_| {
        (
            "E-4506",
            "Decoded Sputnik TELEM bytes are not valid UTF-8.".to_string(),
        )
    })?;
    parse_standard_json(json_str).map_err(|e| {
        (
            "E-4506",
            format!("Sputnik TELEM JSON payload invalid: {}", e),
        )
    })
}

// ============================================================================
// 7. ABAP Compatibility Layer for Visual Basic 6.0 (E-4507)
// ============================================================================
//
// The payload travels as a VB6 standard module (.bas, CRLF, ANSI) written in ABAP
// style: a customer-namespace (Z*/Y*) module name, START_OF_SELECTION, the JSON as
// an internal table of char72 lines, and a closing BAPI_TRANSACTION_COMMIT that
// carries the line count and a CRC-16-CCITT of the payload.

const ABAP_VB_LINE_WIDTH: usize = 72;
const ABAP_VB_MODULE: &str = "ZMYST_ABAP_COMPAT";

fn abap_vb_err(msg: impl Into<String>) -> (&'static str, String) {
    ("E-4507", msg.into())
}

/// JSON text with every non-ASCII character as a \uXXXX escape (VB6 modules are ANSI).
fn json_ascii_only(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{:04x}", u));
            }
        }
    }
    out
}

/// Encode a `JsonValue` as an ABAP-flavoured Visual Basic 6.0 module.
pub fn encode_abap_vb6(val: &JsonValue) -> String {
    let json = json_ascii_only(&emit_standard_json(val));
    let chunks: Vec<&str> = json
        .as_bytes()
        .chunks(ABAP_VB_LINE_WIDTH)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    let n = chunks.len();
    let crc = crc16_ccitt(json.as_bytes());
    let mut lines: Vec<String> = vec![
        format!("Attribute VB_Name = \"{}\"", ABAP_VB_MODULE),
        "' *&---------------------------------------------------------------------*".to_string(),
        format!("' *& Report  {}  (ABAP 4.6C compatibility layer for VB6)", ABAP_VB_MODULE),
        "' *&---------------------------------------------------------------------*".to_string(),
        "Option Explicit".to_string(),
        "Option Base 0".to_string(),
        String::new(),
        format!(
            "Private gt_payload(0 To {}) As String  ' DATA gt_payload TYPE STANDARD TABLE OF char72.",
            n - 1
        ),
        "Private sy_subrc As Integer              ' sy-subrc".to_string(),
        String::new(),
        "Public Sub START_OF_SELECTION()".to_string(),
    ];
    for (i, chunk) in chunks.iter().enumerate() {
        lines.push(format!(
            "    gt_payload({}) = \"{}\"",
            i,
            chunk.replace('"', "\"\"")
        ));
    }
    lines.push(format!(
        "    Call BAPI_TRANSACTION_COMMIT({}, &H{:04X}&)",
        n, crc
    ));
    lines.push(
        "    If sy_subrc <> 0 Then Err.Raise vbObjectError + 4507, \"ZMYST\", \"MESSAGE e001(zmyst).\""
            .to_string(),
    );
    lines.push("End Sub".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

/// Strictly decode and validate an ABAP-VB6 compatibility module (catalog `E-4507`).
pub fn decode_abap_vb6(input: &str) -> Result<JsonValue, (&'static str, String)> {
    if !input.contains("\r\n") || input.replace("\r\n", "").contains('\n') {
        return Err(abap_vb_err(
            "VB6 .bas modules require CRLF line endings (bare LF detected).",
        ));
    }
    if !input.is_ascii() {
        return Err(abap_vb_err(
            "VB6 module contains non-ANSI bytes; escape them as \\uXXXX inside the JSON.",
        ));
    }
    let lines: Vec<&str> = input.trim_end_matches("\r\n").split("\r\n").collect();

    let name = lines
        .first()
        .and_then(|l| l.strip_prefix("Attribute VB_Name = \""))
        .and_then(|l| l.strip_suffix('"'))
        .ok_or_else(|| abap_vb_err("First line must be 'Attribute VB_Name = \"Z...\"'."))?;
    if !(name.starts_with('Z') || name.starts_with('Y')) || name.len() > 30 {
        return Err(abap_vb_err(format!(
            "Module '{}' is outside the ABAP customer namespace (must start with Z or Y, max 30 chars).",
            name
        )));
    }
    if !lines.iter().any(|l| l.trim() == "Option Explicit") {
        return Err(abap_vb_err(
            "Missing 'Option Explicit' (implicit Variants violate ABAP strict typing).",
        ));
    }
    let start = lines
        .iter()
        .position(|l| l.trim() == "Public Sub START_OF_SELECTION()")
        .ok_or_else(|| abap_vb_err("Missing 'Public Sub START_OF_SELECTION()' event block."))?;
    let end = lines[start..]
        .iter()
        .position(|l| l.trim() == "End Sub")
        .map(|p| p + start)
        .ok_or_else(|| abap_vb_err("START_OF_SELECTION is not closed with 'End Sub'."))?;

    let mut payload = String::new();
    let mut count = 0usize;
    let mut commit: Option<(usize, u16)> = None;
    for line in &lines[start + 1..end] {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("gt_payload(") {
            if commit.is_some() {
                return Err(abap_vb_err(
                    "APPEND to gt_payload after BAPI_TRANSACTION_COMMIT.",
                ));
            }
            let (idx, lit) = rest
                .split_once(") = ")
                .ok_or_else(|| abap_vb_err(format!("Malformed payload line '{}'.", t)))?;
            if idx.parse::<usize>().ok() != Some(count) {
                return Err(abap_vb_err(format!(
                    "gt_payload index {} out of sequence (expected {}).",
                    idx, count
                )));
            }
            let inner = lit
                .strip_prefix('"')
                .and_then(|l| l.strip_suffix('"'))
                .ok_or_else(|| {
                    abap_vb_err(format!(
                        "Payload line {} is not a VB string literal.",
                        count
                    ))
                })?;
            if inner.replace("\"\"", "").contains('"') {
                return Err(abap_vb_err(format!(
                    "Unescaped quote in payload line {} (use \"\").",
                    count
                )));
            }
            let chunk = inner.replace("\"\"", "\"");
            if chunk.len() > ABAP_VB_LINE_WIDTH {
                return Err(abap_vb_err(format!(
                    "Payload line {} is {} chars; char72 allows {}.",
                    count,
                    chunk.len(),
                    ABAP_VB_LINE_WIDTH
                )));
            }
            payload.push_str(&chunk);
            count += 1;
        } else if let Some(rest) = t.strip_prefix("Call BAPI_TRANSACTION_COMMIT(") {
            let args = rest
                .strip_suffix(')')
                .ok_or_else(|| abap_vb_err("Malformed BAPI_TRANSACTION_COMMIT call."))?;
            let (n, crc) = args.split_once(", &H").ok_or_else(|| {
                abap_vb_err("BAPI_TRANSACTION_COMMIT needs (<lines>, &H<CRC16>&).")
            })?;
            let crc = crc.strip_suffix('&').ok_or_else(|| {
                abap_vb_err("CRC literal must carry the VB Long suffix '&' (&HFFFF alone is -1).")
            })?;
            let n = n
                .parse::<usize>()
                .map_err(|_| abap_vb_err(format!("Bad line count '{}'.", n)))?;
            let crc = u16::from_str_radix(crc, 16)
                .map_err(|_| abap_vb_err(format!("Bad CRC-16 literal '{}'.", crc)))?;
            commit = Some((n, crc));
        }
    }
    let (declared_n, declared_crc) = commit
        .ok_or_else(|| abap_vb_err("Missing BAPI_TRANSACTION_COMMIT (LUW never committed)."))?;
    if count == 0 {
        return Err(abap_vb_err(
            "Internal table gt_payload is empty (sy-subrc = 4).",
        ));
    }
    if declared_n != count {
        return Err(abap_vb_err(format!(
            "BAPI_TRANSACTION_COMMIT declares {} lines but gt_payload has {}.",
            declared_n, count
        )));
    }
    let decl = format!("Private gt_payload(0 To {}) As String", count - 1);
    if !lines.iter().any(|l| l.starts_with(&decl)) {
        return Err(abap_vb_err(format!(
            "Missing or wrong declaration '{}'.",
            decl
        )));
    }
    let actual_crc = crc16_ccitt(payload.as_bytes());
    if actual_crc != declared_crc {
        return Err(abap_vb_err(format!(
            "CRC-16-CCITT mismatch: declared {:04X}, actual {:04X} (transport request corrupted).",
            declared_crc, actual_crc
        )));
    }
    parse_standard_json(&payload)
        .map_err(|e| abap_vb_err(format!("gt_payload JSON invalid: {}", e)))
}

// ============================================================================
// 8. ANSI MUMPS (M) Global Export (E-4508)
// ============================================================================

const MUMPS_CHUNK: usize = 200;
const MUMPS_ROUTINE: &str = "ZMYSTGBL";

fn mumps_err(msg: impl Into<String>) -> (&'static str, String) {
    ("E-4508", msg.into())
}

fn mumps_quote(v: &str) -> String {
    format!("\"{}\"", v.replace('"', "\"\""))
}

/// Encode a `JsonValue` as an ANSI X11.1 MUMPS routine writing `^MYST(1999,"PAYLOAD",n)` nodes.
pub fn encode_mumps(val: &JsonValue) -> String {
    let json = json_ascii_only(&emit_standard_json(val));
    let chunks: Vec<&str> = json
        .as_bytes()
        .chunks(MUMPS_CHUNK)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    let crc = crc16_ccitt(json.as_bytes());
    let mut lines = vec![
        format!(
            "{} ;API MYSTIFIER/ESB99;GLOBAL PAYLOAD EXPORT;;1999.4;ANSI X11.1-1995",
            MUMPS_ROUTINE
        ),
        " ;;Z namespace = site-specific. Do not distribute via KIDS.".to_string(),
        " K ^MYST(1999,\"PAYLOAD\")".to_string(),
        format!(
            " S ^MYST(1999,\"PAYLOAD\",0)={}",
            mumps_quote(&format!("MYST PAYLOAD^1999.4^{}^{:04X}", chunks.len(), crc))
        ),
    ];
    for (i, c) in chunks.iter().enumerate() {
        lines.push(format!(
            " S ^MYST(1999,\"PAYLOAD\",{})={}",
            i + 1,
            mumps_quote(c)
        ));
    }
    lines.push(" Q".to_string());
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Strictly decode and validate a MUMPS global-export routine (catalog `E-4508`).
pub fn decode_mumps(input: &str) -> Result<JsonValue, (&'static str, String)> {
    let s = input.replace("\r\n", "\n");
    if !s.is_ascii() {
        return Err(mumps_err(
            "MUMPS routine contains non-ASCII bytes; escape them as \\uXXXX inside the JSON.",
        ));
    }
    let lines: Vec<&str> = s.trim_end_matches('\n').split('\n').collect();
    let first = lines.first().copied().unwrap_or("");
    let label: String = first
        .chars()
        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '%')
        .collect();
    if label.is_empty() || label.chars().next().map_or(true, |c| c.is_ascii_digit()) {
        return Err(mumps_err(
            "Line 1 must start with an uppercase routine label.",
        ));
    }
    let after = &first[label.len()..];
    if !(after.is_empty() || after.starts_with(' ')) {
        return Err(mumps_err(
            "Line 1 must start with an uppercase routine label.",
        ));
    }
    if !label.starts_with('Z') || label.len() > 8 {
        return Err(mumps_err(format!(
            "Routine '{}' must be in the site-local Z namespace and at most 8 characters.",
            label
        )));
    }
    if lines.last().copied() != Some(" Q") {
        return Err(mumps_err(
            "Routine must end with ' Q' (falls off the end into the next routine).",
        ));
    }
    let node_prefix = "S ^MYST(1999,\"PAYLOAD\",";
    let mut zero: Option<String> = None;
    let mut nodes: Vec<String> = Vec::new();
    for (n, line) in lines.iter().enumerate().skip(1) {
        let line_no = n + 1;
        let mut ch = line.chars();
        let ok_start =
            ch.next() == Some(' ') && matches!(ch.next(), Some(c) if c != ' ' && c != '\t');
        if !ok_start {
            return Err(mumps_err(format!(
                "Line {}: every line after the label must start with exactly one space (linestart).",
                line_no
            )));
        }
        let body = &line[1..];
        if body.starts_with(';') {
            continue;
        }
        let word: String = body
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        if word.len() > 1 {
            return Err(mumps_err(format!(
                "Line {}: command '{}' must be abbreviated (S, K, Q). Nobody types SET.",
                line_no, word
            )));
        }
        if body == "Q" || body.starts_with("K ^MYST(1999,\"PAYLOAD\")") {
            continue;
        }
        let rest = body.strip_prefix(node_prefix).ok_or_else(|| {
            mumps_err(format!(
                "Line {}: expected S ^MYST(1999,\"PAYLOAD\",n)=\"...\".",
                line_no
            ))
        })?;
        let (sub, lit) = rest.split_once(")=").ok_or_else(|| {
            mumps_err(format!(
                "Line {}: expected S ^MYST(1999,\"PAYLOAD\",n)=\"...\".",
                line_no
            ))
        })?;
        let sub: usize = sub
            .parse()
            .map_err(|_| mumps_err(format!("Line {}: bad subscript '{}'.", line_no, sub)))?;
        let inner = lit
            .strip_prefix('"')
            .and_then(|l| l.strip_suffix('"'))
            .filter(|i| !i.replace("\"\"", "").contains('"'))
            .ok_or_else(|| {
                mumps_err(format!(
                    "Line {}: value is not a valid M string literal.",
                    line_no
                ))
            })?;
        let value = inner.replace("\"\"", "\"");
        if value.len() > 255 {
            return Err(mumps_err(format!(
                "Line {}: string of {} chars exceeds the 255-character M string limit.",
                line_no,
                value.len()
            )));
        }
        if sub == 0 {
            zero = Some(value);
        } else {
            if sub != nodes.len() + 1 {
                return Err(mumps_err(format!(
                    "Line {}: node {} out of $ORDER sequence (expected {}).",
                    line_no,
                    sub,
                    nodes.len() + 1
                )));
            }
            nodes.push(value);
        }
    }
    let zero = zero.ok_or_else(|| mumps_err("Missing zero node ^MYST(1999,\"PAYLOAD\",0)."))?;
    let zp: Vec<&str> = zero.split('^').collect();
    let valid_zero = zp.len() == 4
        && zp[0] == "MYST PAYLOAD"
        && !zp[2].is_empty()
        && zp[2].chars().all(|c| c.is_ascii_digit())
        && zp[3].len() == 4
        && zp[3]
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c));
    if !valid_zero {
        return Err(mumps_err(format!(
            "Zero node '{}' is not \"MYST PAYLOAD^<version>^<count>^<CRC16>\".",
            zero
        )));
    }
    if zp[2].parse::<usize>().ok() != Some(nodes.len()) {
        return Err(mumps_err(format!(
            "Zero node declares {} nodes but the global has {}.",
            zp[2],
            nodes.len()
        )));
    }
    if nodes.is_empty() {
        return Err(mumps_err(
            "Global ^MYST(1999,\"PAYLOAD\") has no data nodes ($DATA=1).",
        ));
    }
    let payload = nodes.concat();
    let actual = format!("{:04X}", crc16_ccitt(payload.as_bytes()));
    if actual != zp[3] {
        return Err(mumps_err(format!(
            "CRC-16-CCITT mismatch: zero node says {}, global holds {} (journal corruption).",
            zp[3], actual
        )));
    }
    parse_standard_json(&payload)
        .map_err(|e| mumps_err(format!("^MYST payload JSON invalid: {}", e)))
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

    #[test]
    fn owl2_rdf_xml_roundtrip_and_strict_web3_validation() {
        let orig = sample_json();
        let wire = encode_owl2_rdf_xml(&orig);
        assert!(wire.contains("http://www.w3.org/2002/07/owl#"));
        assert!(wire.contains("<owl:Restriction>"));
        let decoded = decode_owl2_rdf_xml(&wire).unwrap();
        assert_eq!(decoded, orig);

        // Blockchain impostor -> E-4504
        let err = decode_owl2_rdf_xml(r#"{"wallet":"0xabc","ethereum":true}"#).unwrap_err();
        assert_eq!(err.0, "E-4504");

        // Missing owl:Restriction -> E-4504
        let bad = wire.replace("<owl:Restriction>", "<owl:Ignore>");
        assert_eq!(decode_owl2_rdf_xml(&bad).unwrap_err().0, "E-4504");
    }

    #[test]
    fn sap_idoc_roundtrip_and_exact_1063_byte_validation() {
        let orig = sample_json();
        let wire = encode_sap_idoc(&orig).unwrap();
        let lines: Vec<&str> = wire.split('\n').collect();
        assert_eq!(lines[0].len(), SAP_IDOC_DC40_LEN);
        assert_eq!(lines[1].len(), SAP_IDOC_DD40_LEN);
        let decoded = decode_sap_idoc(&wire).unwrap();
        assert_eq!(decoded, orig);

        // Trim 1 space off EDI_DD40 (1062 bytes instead of 1063) -> E-4505
        let bad = format!("{}\n{}", lines[0], &lines[1][..1062]);
        assert_eq!(decode_sap_idoc(&bad).unwrap_err().0, "E-4505");
    }

    #[test]
    fn sputnik_nip16_roundtrip_and_crc16_validation() {
        let orig = sample_json();
        let wire = encode_sputnik_nip16(&orig);
        assert!(wire.starts_with("PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|"));
        assert!(wire.ends_with("|END:OKB1"));
        assert_eq!(decode_sputnik_nip16(&wire).unwrap(), orig);

        // Corrupt CRC16 -> E-4506
        let bad = wire
            .replace("|END:OKB1", "")
            .replace("CRC16:", "CRC16:DEAD");
        assert_eq!(
            decode_sputnik_nip16(&format!("{}|END:OKB1", bad))
                .unwrap_err()
                .0,
            "E-4506"
        );
    }

    #[test]
    fn abap_vb6_roundtrip_and_validation() {
        let orig = parse_standard_json(
            r#"{"order_id":1999,"customer":"Ääkkönen \"Acme\" Oy","note":"x","tags":["soa","hl7|pipe^hat"],"long":"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789"}"#,
        )
        .unwrap();
        let wire = encode_abap_vb6(&orig);
        assert!(wire.starts_with("Attribute VB_Name = \"ZMYST_ABAP_COMPAT\"\r\n"));
        assert!(wire.is_ascii());
        assert!(wire.contains("Call BAPI_TRANSACTION_COMMIT("));
        assert_eq!(decode_abap_vb6(&wire).unwrap(), orig);

        assert_eq!(
            decode_abap_vb6(&wire.replace("\r\n", "\n")).unwrap_err().0,
            "E-4507"
        );
        assert_eq!(
            decode_abap_vb6(&wire.replace("ZMYST_ABAP_COMPAT", "MYST_ABAP"))
                .unwrap_err()
                .0,
            "E-4507"
        );
        let bad_crc = wire.replace("&H", "&H1");
        assert_eq!(decode_abap_vb6(&bad_crc).unwrap_err().0, "E-4507");
        let no_commit: String = wire
            .split("\r\n")
            .filter(|l| !l.contains("BAPI_TRANSACTION_COMMIT"))
            .collect::<Vec<_>>()
            .join("\r\n");
        assert_eq!(decode_abap_vb6(&no_commit).unwrap_err().0, "E-4507");
    }

    #[test]
    fn mumps_roundtrip_and_validation() {
        let orig = sample_json();
        let wire = encode_mumps(&orig);
        assert!(wire.starts_with("ZMYSTGBL ;"));
        assert!(wire.ends_with("\n Q\n"));
        assert_eq!(decode_mumps(&wire).unwrap(), orig);
        assert_eq!(
            decode_mumps(&wire.replace("ZMYSTGBL", "MYSTGBL"))
                .unwrap_err()
                .0,
            "E-4508"
        );
        assert_eq!(
            decode_mumps(&wire.replace(
                " S ^MYST(1999,\"PAYLOAD\",1)",
                " SET ^MYST(1999,\"PAYLOAD\",1)"
            ))
            .unwrap_err()
            .0,
            "E-4508"
        );
        assert_eq!(
            decode_mumps(&wire.replace("\n Q\n", "\n")).unwrap_err().0,
            "E-4508"
        );
    }
}

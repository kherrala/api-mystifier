//! EsotericBridge codecs, second wave: byte-for-byte ports of the JavaScript reference codecs in
//! `netlify/functions/mystifier.mjs`.
//!
//! * X.500 Directory Entry in DER, wrapped in PEM-like armour (catalog `E-4509`)
//! * GSM 03.40 SMS-SUBMIT PDUs over an AT modem session (catalog `E-4510`)
//! * NMT-450 DTMF data call (catalog `E-4511`)
//!
//! All three encoders serialise the payload with [`js_json_stringify`], which reproduces
//! ECMAScript `JSON.stringify` exactly (number formatting, `\b`/`\f` escapes, integer-index key
//! ordering, last-wins duplicate keys), so the wire output is identical to the Netlify edge.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::broken_json::{parse_standard_json, JsonValue};
use crate::crypto::{base64_encode, hex_encode_upper};
use crate::esoteric_wire::crc16_ccitt;

type CodecError = (&'static str, String);

// ============================================================================
// ECMAScript-compatible JSON.stringify
// ============================================================================

/// Serialise a `JsonValue` exactly like ECMAScript `JSON.stringify` would serialise the value
/// `JSON.parse` produces for the same document.
pub fn js_json_stringify(val: &JsonValue) -> String {
    let mut out = String::new();
    write_js_value(val, &mut out);
    out
}

fn write_js_value(val: &JsonValue, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(n) => {
            // JS numbers are doubles: integers beyond 2^53 lose precision on JSON.parse.
            if n.unsigned_abs() > (1u64 << 53) {
                out.push_str(&js_number(*n as f64));
            } else {
                out.push_str(&n.to_string());
            }
        }
        JsonValue::Float(f) => {
            if f.is_finite() {
                out.push_str(&js_number(*f));
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => write_js_quoted(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_js_value(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (i, (k, v)) in js_property_order(entries).into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_js_quoted(k, out);
                out.push(':');
                write_js_value(v, out);
            }
            out.push('}');
        }
    }
}

/// A canonical array index ("0", "1", ... "4294967294") as ECMAScript defines it.
fn js_array_index(key: &str) -> Option<u32> {
    if key.is_empty() || key.len() > 10 || !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if key.len() > 1 && key.starts_with('0') {
        return None;
    }
    let v: u64 = key.parse().ok()?;
    if v < u32::MAX as u64 {
        Some(v as u32)
    } else {
        None
    }
}

/// OrdinaryOwnPropertyKeys: integer indices ascending, then string keys in creation order.
/// Duplicate keys keep their first position and their last value (JSON.parse semantics).
fn js_property_order(entries: &[(String, JsonValue)]) -> Vec<(&str, &JsonValue)> {
    let mut dedup: Vec<(&str, &JsonValue)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if let Some(slot) = dedup.iter_mut().find(|(ek, _)| *ek == k.as_str()) {
            slot.1 = v;
        } else {
            dedup.push((k.as_str(), v));
        }
    }
    let mut indices: Vec<(u32, &str, &JsonValue)> = Vec::new();
    let mut strings: Vec<(&str, &JsonValue)> = Vec::new();
    for (k, v) in dedup {
        match js_array_index(k) {
            Some(i) => indices.push((i, k, v)),
            None => strings.push((k, v)),
        }
    }
    indices.sort_by_key(|(i, _, _)| *i);
    indices
        .into_iter()
        .map(|(_, k, v)| (k, v))
        .chain(strings)
        .collect()
}

fn write_js_quoted(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript Number::toString(10) for a finite double.
fn js_number(f: f64) -> String {
    if f == 0.0 {
        return "0".to_string(); // also covers -0
    }
    let sign = if f < 0.0 { "-" } else { "" };
    // Rust's `{:e}` yields the shortest round-tripping digits, like ECMAScript.
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let exp: i32 = exp.parse().unwrap_or(0);
    let k = digits.len() as i32;
    let n = exp + 1;
    let body = if k <= n && n <= 21 {
        format!("{}{}", digits, "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let e = n - 1;
        let esign = if e < 0 { '-' } else { '+' };
        if k == 1 {
            format!("{}e{}{}", digits, esign, e.abs())
        } else {
            format!("{}.{}e{}{}", &digits[..1], &digits[1..], esign, e.abs())
        }
    };
    format!("{}{}", sign, body)
}

/// ECMAScript `String.prototype.trim` whitespace (WhiteSpace + LineTerminator).
fn js_is_ws(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

fn crc_hex(data: &[u8]) -> String {
    format!("{:04X}", crc16_ccitt(data))
}

/// Node `Buffer.toString("ascii")`: every byte with its high bit stripped.
fn node_ascii(bytes: &[u8]) -> String {
    bytes.iter().map(|b| (b & 0x7f) as char).collect()
}

/// Node `Buffer.from(s, "base64")` for input already restricted to `[A-Za-z0-9+/=]`:
/// decoding stops at the first `=`, a trailing partial quantum yields its complete bytes.
fn node_base64_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut nbits = 0u32;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        acc = (acc << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
            acc &= (1 << nbits) - 1;
        }
    }
    out
}

// ============================================================================
// X.500 Directory Entry (DER) (E-4509)
// ============================================================================

const X500_OID: [(&str, &str); 6] = [
    ("C", "2.5.4.6"),
    ("O", "2.5.4.10"),
    ("OU", "2.5.4.11"),
    ("CN", "2.5.4.3"),
    ("serialNumber", "2.5.4.5"),
    ("description", "2.5.4.13"),
];
const OID_SERIAL_NUMBER: &str = "2.5.4.5";
const OID_DESCRIPTION: &str = "2.5.4.13";
const X500_UB_DESCRIPTION: usize = 1024;
const X500_CHUNK: usize = 1000; // leaves room for the "NNNN " sequence prefix
const X500_BEGIN: &str = "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: ";
const X500_END: &str = "\n-----END X.500 DIRECTORY ENTRY-----";

fn x500_oid(name: &str) -> &'static str {
    X500_OID
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, o)| *o)
        .unwrap_or("")
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let mut bytes = Vec::new();
    let mut v = n;
    while v > 0 {
        bytes.insert(0, (v & 0xff) as u8);
        v >>= 8;
    }
    bytes.insert(0, 0x80 | bytes.len() as u8);
    bytes
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_oid(oid: &str) -> Vec<u8> {
    let parts: Vec<u64> = oid.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    let mut out = vec![(40 * parts[0] + parts[1]) as u8];
    for &p in &parts[2..] {
        let mut stack = vec![(p & 0x7f) as u8];
        let mut v = p >> 7;
        while v > 0 {
            stack.insert(0, 0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        out.extend(stack);
    }
    der_tlv(0x06, &out)
}

/// DER SET OF ordering: compare encodings, the shorter one padded with zero octets.
fn der_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

fn der_set_of(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort_by(|a, b| der_cmp(a, b));
    der_tlv(0x31, &items.concat())
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &items.concat())
}

fn der_ava(ty: &str, tag: u8, value: &str) -> Vec<u8> {
    der_seq(&[der_oid(x500_oid(ty)), der_tlv(tag, value.as_bytes())])
}

/// Encode a `JsonValue` as an X.500 directory entry: DER `SEQUENCE { Name, Attributes }` with a
/// C/O/OU/CN RDNSequence, a CRC-16 `serialNumber` and the JSON split into `description` values.
pub fn encode_x500(val: &JsonValue) -> String {
    let json = js_json_stringify(val);
    let crc = crc_hex(json.as_bytes());
    let chars: Vec<char> = json.chars().collect();
    let chunks: Vec<String> = chars
        .chunks(X500_CHUNK)
        .map(|c| c.iter().collect())
        .collect();
    let cn = format!("Payload {}", crc);
    let rdn: [(&str, u8, &str); 4] = [
        ("C", 0x13, "FI"),
        ("O", 0x0c, "API Mystifier ESB99"),
        ("OU", 0x0c, "Middleware Directory"),
        ("CN", 0x0c, &cn),
    ];
    let name = der_seq(
        &rdn.iter()
            .map(|(t, tag, v)| der_set_of(vec![der_ava(t, *tag, v)]))
            .collect::<Vec<_>>(),
    );
    let descriptions: Vec<Vec<u8>> = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| der_tlv(0x0c, format!("{:04} {}", i + 1, c).as_bytes()))
        .collect();
    let attrs = der_seq(&[
        der_seq(&[
            der_oid(OID_SERIAL_NUMBER),
            der_set_of(vec![der_tlv(0x13, crc.as_bytes())]),
        ]),
        der_seq(&[der_oid(OID_DESCRIPTION), der_set_of(descriptions)]),
    ]);
    let der = der_seq(&[name, attrs]);
    let raw = base64_encode(&der);
    let b64 = raw
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let dn = format!(
        "CN=Payload {}, OU=Middleware Directory, O=API Mystifier ESB99, C=FI",
        crc
    );
    format!(
        "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: {}\n\n{}\n-----END X.500 DIRECTORY ENTRY-----\n",
        dn, b64
    )
}

#[derive(Clone, Copy)]
struct DerEl {
    tag: u8,
    pos: usize,
    start: usize,
    end: usize,
}

impl DerEl {
    fn raw<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.pos..self.end]
    }
    fn content<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.start..self.end]
    }
}

fn der_read(buf: &[u8], pos: usize, expect: Option<u8>, what: &str) -> Result<DerEl, String> {
    if pos + 2 > buf.len() {
        return Err(format!("truncated {}", what));
    }
    let tag = buf[pos];
    if let Some(e) = expect {
        if tag != e {
            return Err(format!("{}: expected tag 0x{:x}, got 0x{:x}", what, e, tag));
        }
    }
    let mut len = buf[pos + 1] as usize;
    let mut hdr = 2;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n == 0 || n > 3 {
            return Err(format!("{}: unsupported length form", what));
        }
        len = 0;
        for i in 0..n {
            len = (len << 8) | buf.get(pos + 2 + i).copied().unwrap_or(0) as usize;
        }
        hdr += n;
        if len < 0x80 || (n > 1 && buf.get(pos + 2) == Some(&0)) {
            return Err(format!("{}: non-minimal DER length encoding", what));
        }
    }
    let end = pos + hdr + len;
    if end > buf.len() {
        return Err(format!("{}: length overruns buffer", what));
    }
    Ok(DerEl {
        tag,
        pos,
        start: pos + hdr,
        end,
    })
}

fn der_parse_children(
    buf: &[u8],
    start: usize,
    end: usize,
    what: &str,
) -> Result<Vec<DerEl>, String> {
    let mut out = Vec::new();
    let mut p = start;
    while p < end {
        let c = der_read(buf, p, None, what)?;
        if c.end > end {
            return Err(format!("{}: child overruns parent", what));
        }
        p = c.end;
        out.push(c);
    }
    Ok(out)
}

/// Dotted OID string, with JavaScript's int32 `<<` arithmetic and `NaN` for empty content.
fn der_oid_string(content: &[u8]) -> String {
    let Some(&first) = content.first() else {
        return "NaN.NaN".to_string();
    };
    let mut parts: Vec<String> = vec![(first / 40).to_string(), (first % 40).to_string()];
    let mut v: i32 = 0;
    for &b in &content[1..] {
        v = (v << 7) | (b & 0x7f) as i32;
        if b & 0x80 == 0 {
            parts.push(v.to_string());
            v = 0;
        }
    }
    parts.join(".")
}

fn der_is_sorted(buf: &[u8], children: &[DerEl]) -> bool {
    children
        .windows(2)
        .all(|w| der_cmp(w[0].raw(buf), w[1].raw(buf)) != Ordering::Greater)
}

/// Strictly decode an X.500 directory entry produced by [`encode_x500`] (catalog `E-4509`).
pub fn decode_x500(input: &str) -> Result<JsonValue, CodecError> {
    let normalised = input.replace("\r\n", "\n");
    let s = normalised.trim_matches(js_is_ws);
    let armour = || {
        (
            "E-4509",
            "Missing -----BEGIN/END X.500 DIRECTORY ENTRY----- armour, DN: line or blank separator."
                .to_string(),
        )
    };
    let rest = s.strip_prefix(X500_BEGIN).ok_or_else(armour)?;
    let nl = rest.find('\n').ok_or_else(armour)?;
    let dn_line = &rest[..nl];
    let rest = rest[nl..].strip_prefix("\n\n").ok_or_else(armour)?;
    let body = rest.strip_suffix(X500_END).ok_or_else(armour)?;
    if body.is_empty()
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\n'))
    {
        return Err(armour());
    }
    let der = node_base64_decode(&body.replace('\n', ""));
    decode_x500_der(&der, dn_line).map_err(|m| ("E-4509", m))
}

fn decode_x500_der(der: &[u8], dn_line: &str) -> Result<JsonValue, String> {
    let top = der_read(der, 0, Some(0x30), "DirectoryEntry")?;
    if top.end != der.len() {
        return Err("trailing bytes after DirectoryEntry".into());
    }
    let children = der_parse_children(der, top.start, top.end, "DirectoryEntry")?;
    if children.len() != 2 {
        return Err("DirectoryEntry must be SEQUENCE { Name, Attributes }".into());
    }
    let (name_el, attrs_el) = (children[0], children[1]);
    if name_el.tag != 0x30 || attrs_el.tag != 0x30 {
        return Err("Name and Attributes must be SEQUENCEs".into());
    }

    let mut rdns: Vec<(&str, String)> = Vec::new();
    let mut order: Vec<&str> = Vec::new();
    for set in der_parse_children(der, name_el.start, name_el.end, "RDNSequence")? {
        if set.tag != 0x31 {
            return Err("RelativeDistinguishedName must be a SET".into());
        }
        let avas = der_parse_children(der, set.start, set.end, "RDN")?;
        if avas.len() != 1 {
            return Err(
                "multi-valued RDNs are not approved by the Directory Management Domain".into(),
            );
        }
        let tv = der_parse_children(der, avas[0].start, avas[0].end, "AttributeTypeAndValue")?;
        if tv.len() < 2 || tv[0].tag != 0x06 {
            return Err("AttributeTypeAndValue must be { OID, value }".into());
        }
        let (oid_el, val_el) = (tv[0], tv[1]);
        let oid = der_oid_string(oid_el.content(der));
        let ty = X500_OID
            .iter()
            .find(|(_, o)| *o == oid)
            .map(|(n, _)| *n)
            .filter(|n| matches!(*n, "C" | "O" | "OU" | "CN"))
            .ok_or_else(|| format!("unexpected RDN attribute {}", oid))?;
        if ty == "C" {
            let cc = node_ascii(val_el.content(der));
            if val_el.tag != 0x13 || cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(
                    "countryName must be a 2-letter PrintableString (X.520 ub-country-code)".into(),
                );
            }
        }
        let value = String::from_utf8_lossy(val_el.content(der)).into_owned();
        match rdns.iter_mut().find(|(t, _)| *t == ty) {
            Some(slot) => slot.1 = value,
            None => rdns.push((ty, value)),
        }
        order.push(ty);
    }
    if order.join(",") != "C,O,OU,CN" {
        return Err(format!(
            "RDNSequence must be C, O, OU, CN (got {})",
            order.join(", ")
        ));
    }
    let rdn = |t: &str| {
        rdns.iter()
            .find(|(k, _)| *k == t)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let dn = format!(
        "CN={}, OU={}, O={}, C={}",
        rdn("CN"),
        rdn("OU"),
        rdn("O"),
        rdn("C")
    );
    if dn_line != dn {
        return Err(format!(
            "DN: line '{}' does not match the encoded name '{}'",
            dn_line, dn
        ));
    }

    let mut serial: Option<String> = None;
    let mut chunks: Option<Vec<(u32, String)>> = None;
    for attr in der_parse_children(der, attrs_el.start, attrs_el.end, "Attributes")? {
        let parts = der_parse_children(der, attr.start, attr.end, "Attribute")?;
        if parts.len() < 2 || parts[0].tag != 0x06 || parts[1].tag != 0x31 {
            return Err("Attribute must be { OID, SET OF value }".into());
        }
        let (oid_el, set_el) = (parts[0], parts[1]);
        let values = der_parse_children(der, set_el.start, set_el.end, "AttributeValues")?;
        if !der_is_sorted(der, &values) {
            return Err("SET OF values are not in DER canonical order".into());
        }
        let oid = der_oid_string(oid_el.content(der));
        if oid == OID_SERIAL_NUMBER {
            serial = values.first().map(|v| node_ascii(v.content(der)));
        } else if oid == OID_DESCRIPTION {
            let mut list = Vec::with_capacity(values.len());
            for v in &values {
                if v.tag != 0x0c {
                    return Err("description values must be UTF8String".into());
                }
                let t = String::from_utf8_lossy(v.content(der)).into_owned();
                if t.chars().count() > X500_UB_DESCRIPTION {
                    return Err(format!(
                        "description value exceeds ub-description ({})",
                        X500_UB_DESCRIPTION
                    ));
                }
                let tb = t.as_bytes();
                if tb.len() < 5 || !tb[..4].iter().all(|b| b.is_ascii_digit()) || tb[4] != b' ' {
                    return Err("description value lacks the NNNN sequence prefix".into());
                }
                let seq: u32 = t[..4].parse().unwrap_or(0);
                list.push((seq, t[5..].to_string()));
            }
            chunks = Some(list);
        } else {
            return Err(format!("unexpected attribute {}", oid));
        }
    }
    let serial = serial.filter(|s| !s.is_empty());
    let (Some(serial), Some(mut chunks)) = (serial, chunks.filter(|c| !c.is_empty())) else {
        return Err("entry needs serialNumber and description attributes".into());
    };
    chunks.sort_by_key(|(n, _)| *n);
    for (i, (n, _)) in chunks.iter().enumerate() {
        if *n as usize != i + 1 {
            return Err(format!("description sequence gap at {}", i + 1));
        }
    }
    let json: String = chunks.into_iter().map(|(_, t)| t).collect();
    let crc = crc_hex(json.as_bytes());
    if serial != crc || rdn("CN") != format!("Payload {}", crc) {
        return Err(format!(
            "serialNumber/CN CRC-16 {} does not match payload {}",
            serial, crc
        ));
    }
    parse_standard_json(&json).map_err(|e| format!("X.500 entry invalid: {}", e))
}

// ============================================================================
// GSM 03.40 SMS-SUBMIT PDUs over an AT modem session (E-4510)
// ============================================================================

const GSM7_BASIC: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
const GSM7_EXT: [(char, u8); 10] = [
    ('\u{0c}', 0x0a),
    ('^', 0x14),
    ('{', 0x28),
    ('}', 0x29),
    ('\\', 0x2f),
    ('[', 0x3c),
    ('~', 0x3d),
    (']', 0x3e),
    ('|', 0x40),
    ('€', 0x65),
];
const GSM_DA: &str = "19990"; // API Mystifier SMS gateway short code
const GSM_ESC: u8 = 0x1b;

fn gsm7_basic_table() -> Vec<char> {
    GSM7_BASIC.chars().collect()
}

/// Septet "units" (1 or 2 septets each, never split across parts), or `None` if the text has a
/// character outside the GSM 03.38 default alphabet and its extension table.
fn gsm7_units(text: &str) -> Option<Vec<Vec<u8>>> {
    let table = gsm7_basic_table();
    let mut units = Vec::new();
    for ch in text.chars() {
        if ch != '\x1b' {
            if let Some(i) = table.iter().position(|c| *c == ch) {
                units.push(vec![i as u8]);
                continue;
            }
        }
        let (_, code) = GSM7_EXT.iter().find(|(c, _)| *c == ch)?;
        units.push(vec![GSM_ESC, *code]);
    }
    Some(units)
}

fn pack_septets(septets: &[u8], bit_offset: usize) -> Vec<u8> {
    let base = bit_offset / 8 * 8;
    let mut out = vec![0u8; (bit_offset + septets.len() * 7).div_ceil(8) - bit_offset / 8];
    for (i, &v) in septets.iter().enumerate() {
        for b in 0..7 {
            if (v >> b) & 1 != 0 {
                let bit = bit_offset + i * 7 + b - base;
                out[bit >> 3] |= 1 << (bit & 7);
            }
        }
    }
    out
}

fn unpack_septets(bytes: &[u8], count: usize, bit_offset: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut v = 0u8;
        for b in 0..7 {
            let bit = bit_offset + i * 7 + b;
            let byte = bytes
                .get(bit >> 3)
                .ok_or_else(|| "user data shorter than UDL".to_string())?;
            if (byte >> (bit & 7)) & 1 != 0 {
                v |= 1 << b;
            }
        }
        out.push(v);
    }
    Ok(out)
}

fn semi_octets(digits: &str) -> String {
    let mut d: Vec<char> = digits.chars().collect();
    if d.len() % 2 == 1 {
        d.push('F');
    }
    d.chunks(2).flat_map(|p| [p[1], p[0]]).collect()
}

/// Encode a `JsonValue` as an AT modem session (`AT+CMGF=0`, `AT+CSMS=0`, then one
/// `AT+CMGS=<n>` / PDU pair per part) of concatenated GSM 03.40 SMS-SUBMIT PDUs. Uses GSM 7-bit
/// packing (with escape table) when possible, otherwise UCS-2. Every byte of the output is ASCII
/// (the JavaScript reference's latin1 string maps 1:1 onto these bytes).
pub fn encode_gsm_sms(val: &JsonValue) -> Result<String, CodecError> {
    let text = js_json_stringify(val);
    // (user data after the UDH, UDL contribution) per part
    let mut bodies: Vec<(Vec<u8>, usize)> = Vec::new();
    let ucs2 = match gsm7_units(&text) {
        Some(units) => {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut cur: Vec<u8> = Vec::new();
            for u in units {
                if cur.len() + u.len() > 153 {
                    parts.push(std::mem::take(&mut cur));
                }
                cur.extend(u);
            }
            parts.push(cur);
            for part in parts {
                bodies.push((pack_septets(&part, 7 * 7), 7 + part.len()));
            }
            false
        }
        None => {
            let mut parts: Vec<Vec<u16>> = Vec::new();
            let mut cur: Vec<u16> = Vec::new();
            let mut buf = [0u16; 2];
            for ch in text.chars() {
                let units = ch.encode_utf16(&mut buf);
                if cur.len() + units.len() > 67 {
                    parts.push(std::mem::take(&mut cur));
                }
                cur.extend_from_slice(units);
            }
            parts.push(cur);
            for part in parts {
                let be: Vec<u8> = part.iter().flat_map(|u| u.to_be_bytes()).collect();
                let udl = 6 + be.len();
                bodies.push((be, udl));
            }
            true
        }
    };
    if bodies.len() > 255 {
        return Err((
            "E-4510",
            "payload needs more than 255 SMS parts".to_string(),
        ));
    }
    let reference = (crc16_ccitt(text.as_bytes()) & 0xff) as u8;
    let total = bodies.len() as u8;
    let mut lines: Vec<String> = vec!["AT+CMGF=0".into(), "AT+CSMS=0".into()];
    for (idx, (body, udl)) in bodies.iter().enumerate() {
        let mut ud = vec![0x05, 0x00, 0x03, reference, total, idx as u8 + 1];
        ud.extend_from_slice(body);
        let tpdu = format!(
            "4100{:02X}81{}00{}{:02X}{}",
            GSM_DA.len(),
            semi_octets(GSM_DA),
            if ucs2 { "08" } else { "00" },
            udl,
            hex_encode_upper(&ud)
        );
        lines.push(format!("AT+CMGS={}", tpdu.len() / 2));
        lines.push(format!("00{}\x1a", tpdu));
    }
    Ok(lines.join("\r") + "\r")
}

/// JavaScript `${x}` of a possibly-undefined octet.
fn js_octet(v: Option<u8>) -> String {
    v.map_or_else(|| "undefined".to_string(), |b| b.to_string())
}

/// Strictly decode an AT+CMGS PDU-mode session produced by [`encode_gsm_sms`] (catalog `E-4510`).
pub fn decode_gsm_sms(input: &str) -> Result<JsonValue, CodecError> {
    let lines: Vec<&str> = input.split('\r').filter(|l| !l.is_empty()).collect();
    if lines.first() != Some(&"AT+CMGF=0") {
        return Err((
            "E-4510",
            "Session must start with AT+CMGF=0 (PDU mode); text mode is for consumers.".into(),
        ));
    }
    decode_gsm_session(&lines).map_err(|m| ("E-4510", m))
}

fn decode_gsm_session(lines: &[&str]) -> Result<JsonValue, String> {
    // JS `null` is the outer None, JS `undefined` (UDH octet past the end) the inner None.
    let mut parts: BTreeMap<Option<u8>, Vec<u16>> = BTreeMap::new();
    let mut total: Option<Option<u8>> = None;
    let mut reference: Option<Option<u8>> = None;
    let mut dcs_seen: Option<u8> = None;
    let basic = gsm7_basic_table();
    let mut i = 1;
    while i < lines.len() {
        if lines[i] == "AT+CSMS=0" {
            i += 1;
            continue;
        }
        let declared = lines[i]
            .strip_prefix("AT+CMGS=")
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| format!("line {}: expected AT+CMGS=<length>", i + 1))?;
        i += 1;
        let pdu_line = lines.get(i).copied().unwrap_or("");
        let hex = pdu_line
            .strip_suffix('\x1a')
            .ok_or_else(|| format!("line {}: PDU must be terminated with Ctrl-Z (0x1A)", i + 1))?;
        if hex.is_empty()
            || hex.len() % 2 != 0
            || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
        {
            return Err(format!("line {}: PDU is not uppercase hex octets", i + 1));
        }
        let b: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap_or(0))
            .collect();
        let at = |p: usize| b.get(p).copied();
        let mut p = 0usize;
        let smsc_len = b[p] as usize;
        p += 1 + smsc_len;
        let tpdu_len = b.len() as i64 - p as i64;
        if declared.parse::<f64>().unwrap_or(f64::NAN) != tpdu_len as f64 {
            return Err(format!(
                "AT+CMGS={} but the TPDU has {} octets",
                declared, tpdu_len
            ));
        }
        let fo = at(p).unwrap_or(0);
        p += 1;
        if fo & 0x03 != 0x01 {
            return Err("TP-MTI is not SMS-SUBMIT".into());
        }
        if fo & 0x18 != 0 {
            return Err("TP-VPF must be 0 (validity periods require a CAB ticket)".into());
        }
        let udhi = fo & 0x40 != 0;
        p += 1; // TP-MR
        let da_digits = at(p);
        p += 1;
        let toa = at(p);
        p += 1;
        let mut da = String::new();
        if let Some(n) = da_digits {
            let da_oct = (n as usize).div_ceil(2);
            let end = (p + da_oct).min(b.len());
            for &o in b.get(p..end).unwrap_or(&[]) {
                da.push_str(&format!("{:x}{:x}", o & 0x0f, o >> 4));
            }
            da.truncate(n as usize);
            da = da.to_uppercase();
            p += da_oct;
        }
        if toa != Some(0x81) || da != GSM_DA {
            return Err(format!(
                "destination {} is not the approved short code {}",
                da, GSM_DA
            ));
        }
        if at(p) != Some(0x00) {
            return Err("TP-PID must be 0x00".into());
        }
        p += 1;
        let dcs = at(p);
        p += 1;
        let dcs =
            match dcs {
                Some(d @ (0x00 | 0x08)) => d,
                Some(d) => return Err(format!("TP-DCS 0x{:x} is neither GSM 7-bit nor UCS-2", d)),
                // The reference calls `undefined.toString(16)` here; keep its TypeError text.
                None => return Err(
                    "SMS payload invalid: Cannot read properties of undefined (reading 'toString')"
                        .into(),
                ),
            };
        if dcs_seen.is_some_and(|d| d != dcs) {
            return Err("mixed data coding schemes across parts".into());
        }
        dcs_seen = Some(dcs);
        let udl = at(p).unwrap_or(0) as usize;
        p += 1;
        let ud: &[u8] = b.get(p..).unwrap_or(&[]);
        if !udhi
            || ud.first() != Some(&0x05)
            || ud.get(1) != Some(&0x00)
            || ud.get(2) != Some(&0x03)
        {
            return Err("missing 8-bit concatenation UDH (05 00 03)".into());
        }
        let (r, t, seq) = (ud.get(3).copied(), ud.get(4).copied(), ud.get(5).copied());
        if reference.is_none() {
            reference = Some(r);
            total = Some(t);
        }
        if reference != Some(r) || total != Some(t) {
            return Err("parts disagree on concatenation reference or total".into());
        }
        let below = seq.is_some_and(|s| s < 1);
        let above = matches!((seq, t), (Some(s), Some(tt)) if s > tt);
        if below || above || parts.contains_key(&seq) {
            return Err(format!("bad or duplicate part sequence {}", js_octet(seq)));
        }
        let mut text: Vec<u16> = Vec::new();
        if dcs == 0x00 {
            if !(7..=160).contains(&udl) {
                return Err(format!("UDL {} out of range for GSM 7-bit", udl));
            }
            let expect_len = (udl * 7).div_ceil(8);
            if ud.len() != expect_len {
                return Err(format!(
                    "user data is {} octets, UDL {} needs {}",
                    ud.len(),
                    udl,
                    expect_len
                ));
            }
            let septets = unpack_septets(ud, udl - 7, 49)?;
            let mut k = 0;
            let mut buf = [0u16; 2];
            while k < septets.len() {
                let v = septets[k];
                let ch = if v == GSM_ESC {
                    k += 1;
                    septets
                        .get(k)
                        .and_then(|e| GSM7_EXT.iter().find(|(_, c)| c == e))
                        .map(|(ch, _)| *ch)
                        .ok_or_else(|| {
                            "escape sequence split across parts or unknown extension character"
                                .to_string()
                        })?
                } else {
                    basic[v as usize]
                };
                text.extend_from_slice(ch.encode_utf16(&mut buf));
                k += 1;
            }
        } else {
            if udl != ud.len() || (udl as i64 - 6) % 2 != 0 {
                return Err("UCS-2 user data length mismatch".into());
            }
            let mut k = 6;
            while k + 1 < ud.len() {
                text.push(u16::from_be_bytes([ud[k], ud[k + 1]]));
                k += 2;
            }
        }
        parts.insert(seq, text);
        i += 1;
    }
    let total = match total {
        None => return Err("no AT+CMGS parts in session".into()),
        Some(t) => t,
    };
    if total.map(|t| t as usize) != Some(parts.len()) {
        return Err(format!(
            "received {} of {} parts",
            parts.len(),
            js_octet(total)
        ));
    }
    let units: Vec<u16> = parts.into_values().flatten().collect();
    // Lone surrogates become U+FFFD, exactly as Buffer.from(text, "utf8") does before the CRC.
    let text = String::from_utf16_lossy(&units);
    if Some(Some((crc16_ccitt(text.as_bytes()) & 0xff) as u8)) != reference {
        return Err("concatenation reference does not match payload checksum".into());
    }
    parse_standard_json(&text).map_err(|e| format!("SMS payload invalid: {}", e))
}

// ============================================================================
// NMT-450 DTMF data call (E-4511)
// ============================================================================

/// Encode a `JsonValue` as an NMT-450 data call: the UTF-8 JSON as 3-digit DTMF octets in
/// 16-octet frames separated by `*`, CRC-16 trailer, and a CRC-derived traffic channel.
pub fn encode_nmt450(val: &JsonValue) -> String {
    let json = js_json_stringify(val);
    let bytes = json.as_bytes();
    let crc = crc16_ccitt(bytes);
    let channel = (crc % 180) + 1;
    let frames: Vec<String> = bytes
        .chunks(16)
        .map(|c| c.iter().map(|b| format!("{:03}", b)).collect())
        .collect();
    [
        "NMT450 MTX:KOUVOLA-1 AREA:19".to_string(),
        format!("CH:{}", channel),
        "ATDT 019990".to_string(),
        "CONNECT 1200/NMT".to_string(),
        format!("DTMF:{}#", frames.join("*")),
        format!("CRC:{:04X}", crc),
        "NO CARRIER".to_string(),
        String::new(),
    ]
    .join("\n")
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn nmt_header_ok(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("NMT450 MTX:") else {
        return false;
    };
    let Some(sp) = rest.find(' ') else {
        return false;
    };
    let (exchange, tail) = rest.split_at(sp);
    let Some(area) = tail.strip_prefix(" AREA:") else {
        return false;
    };
    !exchange.is_empty()
        && exchange
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        && (1..=2).contains(&area.len())
        && all_digits(area)
}

/// Strictly decode an NMT-450 DTMF data call produced by [`encode_nmt450`] (catalog `E-4511`).
pub fn decode_nmt450(input: &str) -> Result<JsonValue, CodecError> {
    let err = |m: String| Err(("E-4511", m));
    let normalised = input.replace("\r\n", "\n");
    let lines: Vec<&str> = normalised.trim_end_matches('\n').split('\n').collect();
    let line = |i: usize| lines.get(i).copied().unwrap_or("");
    if !nmt_header_ok(line(0)) {
        return err("First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.".into());
    }
    let ch = line(1).strip_prefix("CH:").filter(|c| all_digits(c));
    let ch_num = ch.map(|c| c.parse::<f64>().unwrap_or(f64::INFINITY));
    let (Some(ch), Some(ch_num)) = (ch, ch_num) else {
        return err("Channel must be CH:1..180 (NMT-450 25 kHz raster).".into());
    };
    if !(1.0..=180.0).contains(&ch_num) {
        return err("Channel must be CH:1..180 (NMT-450 25 kHz raster).".into());
    }
    if !line(2).strip_prefix("ATDT ").is_some_and(all_digits) {
        return err("Missing ATDT dial line.".into());
    }
    if lines.get(3) != Some(&"CONNECT 1200/NMT") {
        return err("Missing 'CONNECT 1200/NMT' (modem never trained).".into());
    }
    let Some(dtmf) = line(4)
        .strip_prefix("DTMF:")
        .and_then(|d| d.strip_suffix('#'))
        .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit() || b == b'*'))
    else {
        return err("DTMF line must be DTMF:<digits and * separators>#.".into());
    };
    let Some(declared) = line(5)
        .strip_prefix("CRC:")
        .filter(|c| c.len() == 4 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')))
    else {
        return err("Missing CRC:<4HEX> line.".into());
    };
    if lines.get(6) != Some(&"NO CARRIER") || lines.len() != 7 {
        return err("Call must end with NO CARRIER (and nothing after it).".into());
    }
    let mut bytes = Vec::new();
    for frame in dtmf.split('*') {
        if frame.is_empty() || frame.len() % 3 != 0 || frame.len() > 48 {
            return err("Each DTMF frame must be 1..16 octets of exactly 3 digits.".into());
        }
        for k in (0..frame.len()).step_by(3) {
            let digits = &frame[k..k + 3];
            let v: u16 = digits.parse().unwrap_or(999);
            if v > 255 {
                return err(format!("DTMF octet {} exceeds 255.", digits));
            }
            bytes.push(v as u8);
        }
    }
    let crc = crc16_ccitt(&bytes);
    if format!("{:04X}", crc) != declared {
        return err(format!(
            "CRC mismatch: declared {} (fading on the 450 MHz band).",
            declared
        ));
    }
    let assigned = (crc % 180) + 1;
    if assigned as f64 != ch_num {
        return err(format!(
            "Payload checksum assigns channel {}, call used CH:{}.",
            assigned, ch
        ));
    }
    let json = String::from_utf8_lossy(&bytes);
    parse_standard_json(&json).map_err(|e| ("E-4511", format!("NMT payload JSON invalid: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated by a throwaway Node script from netlify/functions/mystifier.mjs.
    // (input JSON, encodeX500, encodeGsmSms, encodeNmt450, JSON.stringify(decoded))
    const GOLDEN: &[(&str, &str, &str, &str, &str)] = &[
        (
            "{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "{\"a\":{\"b\":[1,2,{\"c\":null}],\"d\":false},\"e\":[[],{}],\"f\":-3.5e-7,\"g\":\"x\"}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload B5EC, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCBCNUVDMGUwDQYDVQQFMQYTBEI1RUMwVAYDVQQNMU0MSzAwMDEgeyJhIjp7ImIi\nOlsxLDIseyJjIjpudWxsfV0sImQiOmZhbHNlfSwiZSI6W1tdLHt9XSwiZiI6LTMu\nNWUtNywiZyI6IngifQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=90\r00410005819199F000005B050003EC010136285158A4DBA04462916EC38BB164AC0D4A3416E9DC75367B93DAF85822B248670EB3E7E54D8A252A8B741BDE86B7F1B136A84D6AE36389CC225D6BE6AA955B3796E82CD289F0A24D0A\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:133\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034097034058123034098034058091049044050044123*034099034058110117108108125093044034100034058102*097108115101125044034101034058091091093044123125*093044034102034058045051046053101045055044034103*034058034120034125#\nCRC:B5EC\nNO CARRIER\n",
            "{\"a\":{\"b\":[1,2,{\"c\":null}],\"d\":false},\"e\":[[],{}],\"f\":-3.5e-7,\"g\":\"x\"}",
        ),
        (
            "{\"greeting\":\"Hyvää päivää €\"}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload FB3E, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGoMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCBGQjNFMEMwDQYDVQQFMQYTBEZCM0UwMgYDVQQNMSsMKTAwMDEgeyJncmVldGlu\nZyI6Ikh5dsOkw6QgcMOkaXbDpMOkIOKCrCJ9\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=45\r00410005819199F00000270500033E01013628D1595E2ED3D3EEB3482742E6EDFB3D08BE4FDBF77BD0A62CDAA400\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:59\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034103114101101116105110103034058034072121118*195164195164032112195164105118195164195164032226*130172034125#\nCRC:FB3E\nNO CARRIER\n",
            "{\"greeting\":\"Hyvää päivää €\"}",
        ),
        (
            "{\"emoji\":\"🚀 Grüße 漢字 Ω\",\"n\":[1,2,3]}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 6562, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGyMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA2NTYyME0wDQYDVQQFMQYTBDY1NjIwPAYDVQQNMTUMMzAwMDEgeyJlbW9qaSI6\nIvCfmoAgR3LDvMOfZSDmvKLlrZcgzqkiLCJuIjpbMSwyLDNdfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=90\r00410005819199F0000850050003620101007B00220065006D006F006A00690022003A0022D83DDE8000200047007200FC00DF006500206F225B57002003A90022002C0022006E0022003A005B0031002C0032002C0033005D007D\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034101109111106105034058034240159154128032071*114195188195159101032230188162229173151032206169*034044034110034058091049044050044051093125#\nCRC:6562\nNO CARRIER\n",
            "{\"emoji\":\"🚀 Grüße 漢字 Ω\",\"n\":[1,2,3]}",
        ),
        (
            "{}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 6696, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGGMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA2Njk2MCEwDQYDVQQFMQYTBDY2OTYwEAYDVQQNMQkMBzAwMDEge30=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=20\r00410005819199F000000B05000396010136A84D0A\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:163\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123125#\nCRC:6696\nNO CARRIER\n",
            "{}",
        ),
        (
            "[1,\"two\",3.25,true,null,1e21,-0,0.000001,1.2345678901234568e+29]",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload FD7E, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHEMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCBGRDdFMF8wDQYDVQQFMQYTBEZEN0UwTgYDVQQNMUcMRTAwMDEgWzEsInR3byIs\nMy4yNSx0cnVlLG51bGwsMWUrMjEsMCwwLjAwMDAwMSwxLjIzNDU2Nzg5MDEyMzQ1\nNjhlKzI5XQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=74\r00410005819199F00000490500037E010136BC184B44BFBF45AC994B5663D1E5F532CB5D67B359B1F24A1663C15830170C0683C162AC984B36A3D56C375C0E1693CD68351BAEBC92E5363E\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:95\nATDT 019990\nCONNECT 1200/NMT\nDTMF:091049044034116119111034044051046050053044116114*117101044110117108108044049101043050049044048044*048046048048048048048049044049046050051052053054*055056057048049050051052053054056101043050057093#\nCRC:FD7E\nNO CARRIER\n",
            "[1,\"two\",3.25,true,null,1e+21,0,0.000001,1.2345678901234568e+29]",
        ),
        (
            "{\"b\":1,\"2\":2,\"1\":3,\"a\":4,\"a\":5,\"10\":0,\"01\":7}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 7730, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGrMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzMwMEYwDQYDVQQFMQYTBDc3MzAwNQYDVQQNMS4MLDAwMDEgeyIxIjozLCIy\nIjoyLCIxMCI6MCwiYiI6MSwiYSI6NSwiMDEiOjd9\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=52\r00410005819199F00000300500033001013628514CA49BB14432914EC612C560221D8C25128B743196282CD2D55822584CA4BB6D52\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:93\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034049034058051044034050034058050044034049048*034058048044034098034058049044034097034058053044*034048049034058055125#\nCRC:7730\nNO CARRIER\n",
            "{\"1\":3,\"2\":2,\"10\":0,\"b\":1,\"a\":5,\"01\":7}",
        ),
        (
            "{\"s\":\"tab\\t nl\\n q\\\" bs\\\\ c\\u0001 b\\b f\\f\",\"ext\":\"{[^~|]}€\"}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 61B5, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHCMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA2MUI1MF0wDQYDVQQFMQYTBDYxQjUwTAYDVQQNMUUMQzAwMDEgeyJzIjoidGFi\nXHQgbmxcbiBxXCIgYnNcXCBjXHUwMDAxIGJcYiBmXGYiLCJleHQiOiJ7W15+fF19\n4oKsIn0=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=85\r00410005819199F0000055050003B501013628D15CA413D1C3E2CD8B0E72B3372F3728BE798940E2F9E6B57981C69B571D0683C540E2CD4B0C326F5E66114B54C6D3453AD106B5E16D289BDE06B8F16D529BB2689302\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:174\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034115034058034116097098092116032110108092110*032113092034032098115092092032099092117048048048*049032098092098032102092102034044034101120116034*058034123091094126124093125226130172034125#\nCRC:61B5\nNO CARRIER\n",
            "{\"s\":\"tab\\t nl\\n q\\\" bs\\\\ c\\u0001 b\\b f\\f\",\"ext\":\"{[^~|]}€\"}",
        ),
        (
            "{\"log\":\"ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 {[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}\",\"seq\":[0,1.5,3,4.5,6,7.5,9,10.5,12,13.5,15,16.5]}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload B8D5, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIIFBzBhMQswCQYDVQQGEwJGSTEcMBoGA1UECgwTQVBJIE15c3RpZmllciBFU0I5\nOTEdMBsGA1UECwwUTWlkZGxld2FyZSBEaXJlY3RvcnkxFTATBgNVBAMMDFBheWxv\nYWQgQjhENTCCBKAwDQYDVQQFMQYTBEI4RDUwggSNBgNVBA0xggSEDIGQMDAwMiB7\nW119e1tdfXtbXX17W119e1tdfXtbXX17W119e1tdfXtbXX17W119e1tdfXtbXX17\nW119e1tdfXtbXX17W119e1tdfXtbXX17W119e1tdfXtbXX17W119Iiwic2VxIjpb\nMCwxLjUsMyw0LjUsNiw3LjUsOSwxMC41LDEyLDEzLjUsMTUsMTYuNV19DIID7TAw\nMDEgeyJsb2ciOiJFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBFU0I5OSBF\nU0I5OSBFU0I5OSB7W119e1tdfXtbXX17W119e1tdfXtbXX17W119e1tdfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=150\r00410005819199F00000A0050003D50901362811FB7D16E944C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509028A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50903723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509048A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50905723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509068A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50907723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A7339D006B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D5090836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF83629114B342FC745BA0D0FC68AB96A\u{1a}\rAT+CMGS=51\r00410005819199F000002E050003D50909583316CD5563D95837578D9563C560AE1A2B2663C566AE1A2B5663C56CAEDAC6B74901\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:158\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034108111103034058034069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032069083066057057032069083*066057057032069083066057057032069083066057057032*069083066057057032069083066057057032069083066057*057032069083066057057032123091093125123091093125*123091093125123091093125123091093125123091093125*123091093125123091093125123091093125123091093125*123091093125123091093125123091093125123091093125*123091093125123091093125123091093125123091093125*123091093125123091093125123091093125123091093125*123091093125123091093125123091093125123091093125*123091093125123091093125123091093125123091093125*034044034115101113034058091048044049046053044051*044052046053044054044055046053044057044049048046*053044049050044049051046053044049053044049054046*053093125#\nCRC:B8D5\nNO CARRIER\n",
            "{\"log\":\"ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 {[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}\",\"seq\":[0,1.5,3,4.5,6,7.5,9,10.5,12,13.5,15,16.5]}",
        ),
        (
            "{\"txt\":\"Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀\"}",
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 0EC8, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIIC7jBhMQswCQYDVQQGEwJGSTEcMBoGA1UECgwTQVBJIE15c3RpZmllciBFU0I5\nOTEdMBsGA1UECwwUTWlkZGxld2FyZSBEaXJlY3RvcnkxFTATBgNVBAMMDFBheWxv\nYWQgMEVDODCCAocwDQYDVQQFMQYTBDBFQzgwggJ0BgNVBA0xggJrDIICZzAwMDEg\neyJ0eHQiOiLOqc68zq3Os86x5ryi5a2X8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qA\nzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68zq3Os86x5ryi5a2X8J+agM6pzrzOrc6z\nzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68zq3Os86x5ryi5a2X\n8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68\nzq3Os86x5ryi5a2X8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8\nouWtl/CfmoDOqc68zq3Os86x5ryi5a2X8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qA\nzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68zq3Os86x5ryi5a2X8J+agM6pzrzOrc6z\nzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68zq3Os86x5ryi5a2X\n8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68\nzq3Os86x5ryi5a2X8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8\nouWtl/CfmoDOqc68zq3Os86x5ryi5a2X8J+agM6pzrzOrc6zzrHmvKLlrZfwn5qA\nzqnOvM6tzrPOsea8ouWtl/CfmoDOqc68zq3Os86x5ryi5a2X8J+agM6pzrzOrc6z\nzrHmvKLlrZfwn5qAzqnOvM6tzrPOsea8ouWtl/CfmoAifQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=150\r00410005819199F000088C050003C80501007B00220074007800740022003A002203A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B1\u{1a}\rAT+CMGS=150\r00410005819199F000088C050003C805026F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE80\u{1a}\rAT+CMGS=150\r00410005819199F000088C050003C8050303A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B3\u{1a}\rAT+CMGS=148\r00410005819199F000088A050003C8050403B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57D83DDE8003A903BC03AD03B303B16F225B57\u{1a}\rAT+CMGS=42\r00410005819199F0000820050003C80505D83DDE8003A903BC03AD03B303B16F225B57D83DDE800022007D\u{1a}\r",
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:5\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034116120116034058034206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*206169206188206173206179206177230188162229173151*240159154128206169206188206173206179206177230188*162229173151240159154128206169206188206173206179*206177230188162229173151240159154128206169206188*206173206179206177230188162229173151240159154128*034125#\nCRC:0EC8\nNO CARRIER\n",
            "{\"txt\":\"Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀Ωμέγα漢字🚀\"}",
        ),
    ];

    // (tampered input, JS outcome): "OK|<JSON.stringify(value)>" or "ERR|<code>|<message>"
    const X500_CASES: &[(&str, &str)] = &[
        (
            "-----BEGIN X.509 DIRECTORY ENTRY-----\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|Missing -----BEGIN/END X.500 DIRECTORY ENTRY----- armour, DN: line or blank separator.",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN:CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|Missing -----BEGIN/END X.500 DIRECTORY ENTRY----- armour, DN: line or blank separator.",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|Missing -----BEGIN/END X.500 DIRECTORY ENTRY----- armour, DN: line or blank separator.",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=SE\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DN: line 'CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=SE' does not match the encoded name 'CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI'",
        ),
        (
            "\u{feff} \r\n-----BEGIN X.500 DIRECTORY ENTRY-----\r\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\r\n\r\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\r\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\r\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\r\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\r\naW9yaXR5Ijp0cnVlfQ==\r\n-----END X.500 DIRECTORY ENTRY-----\r\n　\n",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ===QUFB\n-----END X.500 DIRECTORY ENTRY-----\n",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGMMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMCcwDQYDVQQFMQYTBDAwMDAwFgYDVQQNMQ8MDTAwMDEgeyJvayI6MX0=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|serialNumber/CN CRC-16 0000 does not match payload 776C",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 0000, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGMMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCAwMDAwMCcwDQYDVQQFMQYTBDc3NkMwFgYDVQQNMQ8MDTAwMDEgeyJvayI6MX0=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|serialNumber/CN CRC-16 776C does not match payload 776C",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 7577, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIIGeTBhMQswCQYDVQQGEwJGSTEcMBoGA1UECgwTQVBJIE15c3RpZmllciBFU0I5\nOTEdMBsGA1UECwwUTWlkZGxld2FyZSBEaXJlY3RvcnkxFTATBgNVBAMMDFBheWxv\nYWQgNzU3NzCCBhIwDQYDVQQFMQYTBDc1NzcwggX/BgNVBA0xggX2DIID7TAwMDEg\neyJrIjoiWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWgyCAgEwMDAy\nIFpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaIn0=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|SET OF values are not in DER canonical order",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 7577, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIIGeTBhMQswCQYDVQQGEwJGSTEcMBoGA1UECgwTQVBJIE15c3RpZmllciBFU0I5\nOTEdMBsGA1UECwwUTWlkZGxld2FyZSBEaXJlY3RvcnkxFTATBgNVBAMMDFBheWxv\nYWQgNzU3NzCCBhIwDQYDVQQFMQYTBDc1NzcwggX/BgNVBA0xggX2DIICATAwMDIg\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWloifQyCA+0wMDAxIHsiayI6IlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa\nWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "OK|{\"k\":\"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ\"}",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 0000, OU=undefined, O=undefined, C=FI\n\nMHcwTDELMAkGA1UEBhMCRkkxJjAIBgNVBAsMAXgwGgYDVQQKDBNBUEkgTXlzdGlm\naWVyIEVTQjk5MRUwEwYDVQQDDAxQYXlsb2FkIDAwMDAwJzANBgNVBAUxBhMENzc2\nQzAWBgNVBA0xDwwNMDAwMSB7Im9rIjoxfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|multi-valued RDNs are not approved by the Directory Management Domain",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=B, O=A, C=fi\n\nMGcwPDELMAkGA1UEBhMCZmkxCjAIBgNVBAoMAUExCjAIBgNVBAsMAUIxFTATBgNV\nBAMMDFBheWxvYWQgNzc2QzAnMA0GA1UEBTEGEwQ3NzZDMBYGA1UEDTEPDA0wMDAx\nIHsib2siOjF9\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|countryName must be a 2-letter PrintableString (X.520 ub-country-code)",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=B, O=A, C=FI\n\nMGcwPDELMAkGA1UEBgwCRkkxCjAIBgNVBAoMAUExCjAIBgNVBAsMAUIxFTATBgNV\nBAMMDFBheWxvYWQgNzc2QzAnMA0GA1UEBTEGEwQ3NzZDMBYGA1UEDTEPDA0wMDAx\nIHsib2siOjF9\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|countryName must be a 2-letter PrintableString (X.520 ub-country-code)",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=B, O=A, C=ÆÉ\n\nMGkwPjENMAsGA1UEBhMEw4bDiTEKMAgGA1UECgwBQTEKMAgGA1UECwwBQjEVMBMG\nA1UEAwwMUGF5bG9hZCA3NzZDMCcwDQYDVQQFMQYTBDc3NkMwFgYDVQQNMQ8MDTAw\nMDEgeyJvayI6MX0=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|countryName must be a 2-letter PrintableString (X.520 ub-country-code)",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=B, O=A, C=FI\n\nMGcwPDEKMAgGA1UECgwBQTELMAkGA1UEBhMCRkkxCjAIBgNVBAsMAUIxFTATBgNV\nBAMMDFBheWxvYWQgNzc2QzAnMA0GA1UEBTEGEwQ3NzZDMBYGA1UEDTEPDA0wMDAx\nIHsib2siOjF9\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|RDNSequence must be C, O, OU, CN (got O, C, OU, CN)",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=undefined, OU=B, O=A, C=FI\n\nMFwwMTELMAkGA1UEBhMCRkkxCjAIBgNVBAoMAUExCjAIBgNVBAsMAUIxCjAIBgNV\nBAUTATEwJzANBgNVBAUxBhMENzc2QzAWBgNVBA0xDwwNMDAwMSB7Im9rIjoxfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|unexpected RDN attribute 2.5.4.5",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=undefined, O=A, C=FI\n\nMGAwNTELMAkGA1UEBhMCRkkxCjAIBgNVBAoMAUExDjAMBgdVBITD289/DAFCMQow\nCAYDVQQDDAF4MCcwDQYDVQQFMQYTBDc3NkMwFgYDVQQNMQ8MDTAwMDEgeyJvayI6\nMX0=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|unexpected RDN attribute 2.5.4.1215752191",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMH0wYTELMAkGA1UEBhMCRkkxHDAaBgNVBAoME0FQSSBNeXN0aWZpZXIgRVNCOTkx\nHTAbBgNVBAsMFE1pZGRsZXdhcmUgRGlyZWN0b3J5MRUwEwYDVQQDDAxQYXlsb2Fk\nIDc3NkMwGDAWBgNVBA0xDwwNMDAwMSB7Im9rIjoxfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|entry needs serialNumber and description attributes",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGTMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMC4wDQYDVQQFMQYTBDc3NkMwHQYDVQQNMRYMCDAwMDMgOjF9DAowMDAx\nIHsib2si\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|description sequence gap at 2",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGTMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMC4wDQYDVQQFMQYTBDc3NkMwHQYDVQQNMRYMCDAwMDEgOjF9DAowMDAx\nIHsib2si\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|description sequence gap at 2",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGLMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMCYwDQYDVQQFMQYTBDc3NkMwFQYDVQQNMQ4MDDAwMSB7Im9rIjoxfQ==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|description value lacks the NNNN sequence prefix",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload B652, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIIE2DBhMQswCQYDVQQGEwJGSTEcMBoGA1UECgwTQVBJIE15c3RpZmllciBFU0I5\nOTEdMBsGA1UECwwUTWlkZGxld2FyZSBEaXJlY3RvcnkxFTATBgNVBAMMDFBheWxv\nYWQgQjY1MjCCBHEwDQYDVQQFMQYTBEI2NTIwggReBgNVBA0xggRVDIIEUTAwMDEg\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR\nUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVE=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|description value exceeds ub-description (1024)",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGeMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMDkwDQYDVQQFMQYTBDc3NkMwFgYDVQQNMQ8MDTAwMDEgeyJvayI6MX0w\nEAYDVQQHMQkMB0tvdXZvbGE=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|unexpected attribute 2.5.4.7",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGMMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMCcwDQYDVQQFMQYTBDc3NkMwFgYDVQQNMQ8MDTAwMDEgeyJvayI6MX0A\nAA==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|trailing bytes after DirectoryEntry",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 3998, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGIMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCAzOTk4MCMwDQYDVQQFMQYTBDM5OTgwEgYDVQQNMQsMCTAwMDEge2JhZA==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|X.500 entry invalid: Expected property name or '}' in JSON at position 1 (line 1 column 2)",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 776C, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIGTMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA3NzZDMC4wDQYDVQQFMQYTBDc3NkMwHQYDVQQNMRYMCDAwMDIgOjF9DAowMDAx\nIHsib2si\n-----END X.500 DIRECTORY ENTRY-----\n",
            "OK|{\"ok\":1}",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMA==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|truncated DirectoryEntry",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMQA=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry: expected tag 0x30, got 0x31",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMIECBQA=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry: non-minimal DER length encoding",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMIIAkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAA==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry: non-minimal DER length encoding",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMIQBAAAA\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry: unsupported length form",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAUA\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry: length overruns buffer",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAYwADAAMAA=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry must be SEQUENCE { Name, Attributes }",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAQwADEA\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|Name and Attributes must be SEQUENCEs",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAYwAjAAMAA=\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|RelativeDistinguishedName must be a SET",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAgwBDECMAAwAA==\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|AttributeTypeAndValue must be { OID, value }",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAowBjEEMAIGADAA\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|AttributeTypeAndValue must be { OID, value }",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAQwAwUA\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|DirectoryEntry: length overruns buffer",
        ),
        (
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=x, OU=y, O=z, C=FI\n\nMAcwAjEDMAEA\n-----END X.500 DIRECTORY ENTRY-----\n",
            "ERR|E-4509|RDNSequence: child overruns parent",
        ),
    ];

    // (tampered input, JS outcome): "OK|<JSON.stringify(value)>" or "ERR|<code>|<message>"
    const GSM_CASES: &[(&str, &str)] = &[
        (
            "",
            "ERR|E-4510|Session must start with AT+CMGF=0 (PDU mode); text mode is for consumers.",
        ),
        (
            "AT+CMGF=1\rAT+CSMS=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r",
            "ERR|E-4510|Session must start with AT+CMGF=0 (PDU mode); text mode is for consumers.",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=81\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r",
            "ERR|E-4510|AT+CMGS=81 but the TPDU has 80 octets",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\r",
            "ERR|E-4510|line 4: PDU must be terminated with Ctrl-Z (0x1A)",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=80\r00410005819199f000004f0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r",
            "ERR|E-4510|line 4: PDU is not uppercase hex octets",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA4000\u{1a}\r",
            "ERR|E-4510|line 4: PDU is not uppercase hex octets",
        ),
        (
            "AT+CMGF=0\rAT+CMGX\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r",
            "ERR|E-4510|line 2: expected AT+CMGS=<length>",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\r",
            "ERR|E-4510|no AT+CMGS parts in session",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=1",
            "ERR|E-4510|line 3: PDU must be terminated with Ctrl-Z (0x1A)",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00400005819199F000000705000301010100\u{1a}\r",
            "ERR|E-4510|TP-MTI is not SMS-SUBMIT",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00510005819199F000000705000301010100\u{1a}\r",
            "ERR|E-4510|TP-VPF must be 0 (validity periods require a CAB ticket)",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005812143F500000705000301010100\u{1a}\r",
            "ERR|E-4510|destination 12345 is not the approved short code 19990",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005919199F000000705000301010100\u{1a}\r",
            "ERR|E-4510|destination 19990 is not the approved short code 19990",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F001000705000301010100\u{1a}\r",
            "ERR|E-4510|TP-PID must be 0x00",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F000040705000301010100\u{1a}\r",
            "ERR|E-4510|TP-DCS 0x4 is neither GSM 7-bit nor UCS-2",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00010005819199F000000705000301010100\u{1a}\r",
            "ERR|E-4510|missing 8-bit concatenation UDH (05 00 03)",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F000000705000401010100\u{1a}\r",
            "ERR|E-4510|missing 8-bit concatenation UDH (05 00 03)",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=16\r00410005819199F0000006050003010101\u{1a}\r",
            "ERR|E-4510|UDL 6 out of range for GSM 7-bit",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=16\r00410005819199F00000A1050003010101\u{1a}\r",
            "ERR|E-4510|UDL 161 out of range for GSM 7-bit",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F000000905000301010100\u{1a}\r",
            "ERR|E-4510|user data is 7 octets, UDL 9 needs 8",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F000000705000301010000\u{1a}\r",
            "ERR|E-4510|bad or duplicate part sequence 0",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F000000705000301010200\u{1a}\r",
            "ERR|E-4510|bad or duplicate part sequence 2",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=17\r00410005819199F000000805000301010136\u{1a}\r",
            "ERR|E-4510|escape sequence split across parts or unknown extension character",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=18\r00410005819199F00000090500030101013601\u{1a}\r",
            "ERR|E-4510|escape sequence split across parts or unknown extension character",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=19\r00410005819199F0000809050003010101004100\u{1a}\r",
            "ERR|E-4510|UCS-2 user data length mismatch",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=14\r00410005819199F000080405000301\u{1a}\r",
            "ERR|E-4510|received 1 of undefined parts",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=13\r00410005819199F0000803050003\u{1a}\r",
            "ERR|E-4510|UCS-2 user data length mismatch",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=15\r00410005819199F00008050500030101\u{1a}\r",
            "ERR|E-4510|UCS-2 user data length mismatch",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=20\r00410005819199F000080A050003010101007B007D\u{1a}\r",
            "ERR|E-4510|concatenation reference does not match payload checksum",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=20\r00410005819199F000080A050003FF0101007B007D\u{1a}\r",
            "ERR|E-4510|concatenation reference does not match payload checksum",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=18\r00410005819199F0000808050003FF0101D83D\u{1a}\r",
            "ERR|E-4510|concatenation reference does not match payload checksum",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=8\r00410005819199F000\u{1a}\r",
            "ERR|E-4510|SMS payload invalid: Cannot read properties of undefined (reading 'toString')",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=7\r00410005819199F0\u{1a}\r",
            "ERR|E-4510|TP-PID must be 0x00",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=3\r00410005\u{1a}\r",
            "ERR|E-4510|destination  is not the approved short code 19990",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=2\r004100\u{1a}\r",
            "ERR|E-4510|destination  is not the approved short code 19990",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=0\r00\u{1a}",
            "ERR|E-4510|TP-MTI is not SMS-SUBMIT",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=0\r05AABB\u{1a}",
            "ERR|E-4510|AT+CMGS=0 but the TPDU has -3 octets",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\rAT+CMGS=90\r00410005819199F0000850050003620101007B00220065006D006F006A00690022003A0022D83DDE8000200047007200FC00DF006500206F225B57002003A90022002C0022006E0022003A005B0031002C0032002C0033005D007D\u{1a}\r",
            "ERR|E-4510|mixed data coding schemes across parts",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=150\r00410005819199F00000A0050003D50901362811FB7D16E944C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50903723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509048A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50905723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509068A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50907723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A7339D006B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D5090836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF83629114B342FC745BA0D0FC68AB96A\u{1a}\rAT+CMGS=51\r00410005819199F000002E050003D50909583316CD5563D95837578D9563C560AE1A2B2663C566AE1A2B5663C56CAEDAC6B74901\u{1a}\r",
            "ERR|E-4510|received 8 of 9 parts",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=150\r00410005819199F00000A0050003D50901362811FB7D16E944C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509028A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50903723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509048A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50905723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509068A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50907723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A7339D006B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D5090836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF83629114B342FC745BA0D0FC68AB96A\u{1a}\rAT+CMGS=51\r00410005819199F000002E050003D50909583316CD5563D95837578D9563C560AE1A2B2663C566AE1A2B5663C56CAEDAC6B74901\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509028A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\r",
            "ERR|E-4510|bad or duplicate part sequence 2",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=150\r00410005819199F00000A0050003D50901362811FB7D16E944C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A00500030009028A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50903723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509048A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50905723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509068A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50907723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A7339D006B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D5090836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF83629114B342FC745BA0D0FC68AB96A\u{1a}\rAT+CMGS=51\r00410005819199F000002E050003D50909583316CD5563D95837578D9563C560AE1A2B2663C566AE1A2B5663C56CAEDAC6B74901\u{1a}\r",
            "ERR|E-4510|parts disagree on concatenation reference or total",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=77\r00410005819199F00000030500031B28D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r",
            "ERR|E-4510|bad or duplicate part sequence 209",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=51\r00410005819199F000002E050003D50909583316CD5563D95837578D9563C560AE1A2B2663C566AE1A2B5663C56CAEDAC6B74901\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D5090836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF836A90D6AC3DBF83629114B342FC745BA0D0FC68AB96A\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50907723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A7339D006B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C9BD406B5E16D7C\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509068A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50905723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509048A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50903723950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D509028A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85B91CA83815E672A0E25498CB818A53612E072A4E85\u{1a}\rAT+CMGS=150\r00410005819199F00000A0050003D50901362811FB7D16E944C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540C5A930970315A7C25C0E549C0A733950712ACCE540\u{1a}\r",
            "OK|{\"log\":\"ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 ESB99 {[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}{[]}\",\"seq\":[0,1.5,3,4.5,6,7.5,9,10.5,12,13.5,15,16.5]}",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=90\r00410005819199F0000850050003620101007B00220065006D006F006A00690022003A0022D83DDE8000200047007200FC00DF006500206F225B57002003A90022002C0022006E0022003A005B0031002C0032002C0033005D007D\u{1a}\r",
            "OK|{\"emoji\":\"🚀 Grüße 漢字 Ω\",\"n\":[1,2,3]}",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=80\r0791531911223344410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r\r\r",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=0080\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "AT+CMGF=0\rAT+CMGS=80\rC8410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}",
            "ERR|E-4510|AT+CMGS=80 but the TPDU has -120 octets",
        ),
        (
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=26\r00410005819199F0000810050003BE0101007B006F006F00700073\u{1a}\r",
            "ERR|E-4510|SMS payload invalid: Expected property name or '}' in JSON at position 1 (line 1 column 2)",
        ),
    ];

    // (tampered input, JS outcome): "OK|<JSON.stringify(value)>" or "ERR|<code>|<message>"
    const NMT_CASES: &[(&str, &str)] = &[
        (
            "",
            "ERR|E-4511|First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.",
        ),
        (
            "NMT450 MTX:kouvola AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:190\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.",
        ),
        (
            "NMT450 MTX: AREA:1\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:181\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Channel must be CH:1..180 (NMT-450 25 kHz raster).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:0\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Channel must be CH:1..180 (NMT-450 25 kHz raster).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:-1\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Channel must be CH:1..180 (NMT-450 25 kHz raster).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:99999999999999999999999\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Channel must be CH:1..180 (NMT-450 25 kHz raster).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:0035\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:36\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Payload checksum assigns channel 35, call used CH:36.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Missing ATDT dial line.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 01999O\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Missing ATDT dial line.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 2400\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Missing 'CONNECT 1200/NMT' (modem never trained).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123A#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|DTMF line must be DTMF:<digits and * separators>#.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|DTMF line must be DTMF:<digits and * separators>#.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|DTMF line must be DTMF:<digits and * separators>#.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:*123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Each DTMF frame must be 1..16 octets of exactly 3 digits.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125**#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Each DTMF frame must be 1..16 octets of exactly 3 digits.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*0581161141171011251#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Each DTMF frame must be 1..16 octets of exactly 3 digits.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:001001001001001001001001001001001001001001001001001#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|Each DTMF frame must be 1..16 octets of exactly 3 digits.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:256#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|DTMF octet 256 exceeds 255.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\ncrc:531a\nNO CARRIER\n",
            "ERR|E-4511|Missing CRC:<4HEX> line.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:0000\nNO CARRIER\n",
            "ERR|E-4511|CRC mismatch: declared 0000 (fading on the 450 MHz band).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER \n",
            "ERR|E-4511|Call must end with NO CARRIER (and nothing after it).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\nRING\n",
            "ERR|E-4511|Call must end with NO CARRIER (and nothing after it).",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\r\nCH:35\r\nATDT 019990\r\nCONNECT 1200/NMT\r\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\r\nCRC:531A\r\nNO CARRIER\r\n\n\n\n",
            "OK|{\"order_id\":1999,\"customer\":\"Acme Corp\",\"total\":42.95,\"priority\":true}",
        ),
        (
            "  NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n",
            "ERR|E-4511|First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:167\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123111111112115#\nCRC:9CBE\nNO CARRIER\n",
            "ERR|E-4511|NMT payload JSON invalid: Expected property name or '}' in JSON at position 1 (line 1 column 2)",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:140\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034120034058034255034125#\nCRC:7AE3\nNO CARRIER\n",
            "OK|{\"x\":\"�\"}",
        ),
        (
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:144\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034120034058049125#\nCRC:ABCD\nNO CARRIER\n",
            "ERR|E-4511|CRC mismatch: declared ABCD (fading on the 450 MHz band).",
        ),
    ];

    /// JSON.parse error texts differ between V8 and our parser, so those are compared by prefix.
    const JSON_PARSE_PREFIXES: [&str; 3] = [
        "X.500 entry invalid: ",
        "SMS payload invalid: ",
        "NMT payload JSON invalid: ",
    ];

    fn parse(s: &str) -> JsonValue {
        parse_standard_json(s).expect("test vector JSON")
    }

    fn check_cases(
        cases: &[(&str, &str)],
        decode: fn(&str) -> Result<JsonValue, CodecError>,
    ) -> usize {
        for (i, (input, outcome)) in cases.iter().enumerate() {
            let got = decode(input);
            if let Some(json) = outcome.strip_prefix("OK|") {
                let v = got.unwrap_or_else(|e| panic!("case {}: expected OK, got {:?}", i, e));
                assert_eq!(js_json_stringify(&v), json, "case {}", i);
            } else {
                let rest = outcome.strip_prefix("ERR|").expect("outcome tag");
                let (code, msg) = rest.split_once('|').expect("code|msg");
                let (gc, gm) = got.expect_err(&format!("case {}: expected {}", i, msg));
                assert_eq!(gc, code, "case {}", i);
                match JSON_PARSE_PREFIXES.iter().find(|p| msg.starts_with(*p)) {
                    Some(p) => assert!(gm.starts_with(p), "case {}: {}", i, gm),
                    None => assert_eq!(gm, msg, "case {}", i),
                }
            }
        }
        cases.len()
    }

    #[test]
    fn gsm7_alphabet_is_128_septets() {
        assert_eq!(gsm7_basic_table().len(), 128);
        assert_eq!(gsm7_basic_table()[0x1b], '\x1b');
    }

    #[test]
    fn js_stringify_matches_v8() {
        for (input, _, _, _, js) in GOLDEN {
            assert_eq!(js_json_stringify(&parse(input)), *js, "{}", input);
        }
        let floats = [
            (1e21, "1e+21"),
            (1e-7, "1e-7"),
            (1.23e-18, "1.23e-18"),
            (-0.0, "0"),
            (0.1 + 0.2, "0.30000000000000004"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (123456789012345680000.0, "123456789012345680000"),
            (0.000001, "0.000001"),
            (2.5e-6, "0.0000025"),
            (-42.95, "-42.95"),
        ];
        for (f, s) in floats {
            assert_eq!(js_number(f), s);
        }
        assert_eq!(
            js_json_stringify(&JsonValue::Int(9007199254740993)),
            "9007199254740992"
        );
    }

    #[test]
    fn x500_encoder_matches_js_golden() {
        for (input, x500, _, _, _) in GOLDEN {
            assert_eq!(encode_x500(&parse(input)), *x500, "{}", input);
        }
    }

    #[test]
    fn gsm_encoder_matches_js_golden() {
        for (input, _, gsm, _, _) in GOLDEN {
            let got = encode_gsm_sms(&parse(input)).expect("encodes");
            assert_eq!(got.as_bytes(), gsm.as_bytes(), "{}", input);
            assert!(got.is_ascii());
        }
    }

    #[test]
    fn nmt450_encoder_matches_js_golden() {
        for (input, _, _, nmt, _) in GOLDEN {
            assert_eq!(encode_nmt450(&parse(input)), *nmt, "{}", input);
        }
    }

    #[test]
    fn decoders_round_trip_js_golden() {
        for (input, x500, gsm, nmt, js) in GOLDEN {
            for (name, got) in [
                ("x500", decode_x500(x500)),
                ("gsm", decode_gsm_sms(gsm)),
                ("nmt", decode_nmt450(nmt)),
            ] {
                let v = got.unwrap_or_else(|e| panic!("{} {}: {:?}", name, input, e));
                assert_eq!(js_json_stringify(&v), *js, "{} {}", name, input);
            }
        }
    }

    #[test]
    fn golden_vectors_cover_all_framings() {
        let multi_x500 = GOLDEN.iter().any(|g| g.4.chars().count() > X500_CHUNK);
        let parts = |s: &str| s.matches("AT+CMGS=").count();
        let gsm7_multi = GOLDEN
            .iter()
            .any(|g| g.2.contains("9199F00000") && parts(g.2) > 1);
        let ucs2_multi = GOLDEN
            .iter()
            .any(|g| g.2.contains("9199F00008") && parts(g.2) > 1);
        let nmt_multi = GOLDEN.iter().any(|g| g.3.contains('*'));
        assert!(multi_x500 && gsm7_multi && ucs2_multi && nmt_multi);
    }

    #[test]
    fn x500_decoder_matches_js_outcomes() {
        assert!(check_cases(X500_CASES, decode_x500) >= 30);
    }

    #[test]
    fn gsm_decoder_matches_js_outcomes() {
        assert!(check_cases(GSM_CASES, decode_gsm_sms) >= 40);
    }

    #[test]
    fn nmt450_decoder_matches_js_outcomes() {
        assert!(check_cases(NMT_CASES, decode_nmt450) >= 25);
    }

    #[test]
    fn gsm_rejects_more_than_255_parts() {
        let big = JsonValue::String("a".repeat(153 * 255));
        let (code, msg) = encode_gsm_sms(&big).unwrap_err();
        assert_eq!(code, "E-4510");
        assert_eq!(msg, "payload needs more than 255 SMS parts");
    }

    #[test]
    fn gsm_escape_units_never_split_across_parts() {
        // "\"" + 151 basic septets fill 152 septets; '{' needs 2 more, so it moves to part 2.
        let v = JsonValue::String(format!("{}{{", "a".repeat(151)));
        let sms = encode_gsm_sms(&v).unwrap();
        assert_eq!(sms.matches("AT+CMGS=").count(), 2);
        assert_eq!(decode_gsm_sms(&sms).unwrap(), v);
    }
}

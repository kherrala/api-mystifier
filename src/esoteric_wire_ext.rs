//! EsotericBridge codecs, second wave:
//!
//! * X.500 Directory Entry in DER, wrapped in PEM-like armour (catalog `E-4509`)
//! * GSM 03.40 SMS-SUBMIT PDUs over an AT modem session (catalog `E-4510`)
//! * NMT-450 DTMF data call (catalog `E-4511`)
//!
//! All three encoders carry the payload as compact JSON from [`emit_standard_json`] (insertion
//! order, duplicate keys preserved). The decoders are strict: framing, lengths, checksums and
//! character sets must be exactly what the encoder produces, and anything else is rejected with
//! the module's catalog code and a message naming the rule that was broken.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::broken_json::{emit_standard_json, parse_standard_json, JsonValue};
use crate::crypto::{base64_decode, base64_encode, hex_encode_upper};
use crate::esoteric_wire::crc16_ccitt;

type CodecError = (&'static str, String);

fn crc_hex(data: &[u8]) -> String {
    format!("{:04X}", crc16_ccitt(data))
}

/// Byte offset of the first non-ASCII byte, if any.
fn first_non_ascii(s: &str) -> Option<usize> {
    s.bytes().position(|b| !b.is_ascii())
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
/// RFC 7468 strict armour: base64 lines of exactly 64 characters, the last one 1..=64.
const X500_LINE: usize = 64;
const X500_BEGIN: &str = "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: ";
const X500_END: &str = "\n-----END X.500 DIRECTORY ENTRY-----";
const X500_RDN_ORDER: [&str; 4] = ["C", "O", "OU", "CN"];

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
    let bytes: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect();
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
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
    let pad = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    (0..n)
        .map(|i| pad(a, i).cmp(&pad(b, i)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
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
    let json = emit_standard_json(val);
    let crc = crc_hex(json.as_bytes());
    let chars: Vec<char> = json.chars().collect();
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
    let descriptions: Vec<Vec<u8>> = chars
        .chunks(X500_CHUNK)
        .enumerate()
        .map(|(i, c)| {
            let text: String = c.iter().collect();
            der_tlv(0x0c, format!("{:04} {}", i + 1, text).as_bytes())
        })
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
        .chunks(X500_LINE)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "{}CN={}, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\n{}{}\n",
        X500_BEGIN, cn, b64, X500_END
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
    let (Some(&tag), Some(&first)) = (buf.get(pos), buf.get(pos + 1)) else {
        return Err(format!("truncated {}", what));
    };
    if let Some(e) = expect {
        if tag != e {
            return Err(format!("{}: expected tag 0x{:x}, got 0x{:x}", what, e, tag));
        }
    }
    let (len, hdr) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return Err(format!("{}: unsupported length form", what));
        }
        let octets = buf
            .get(pos + 2..pos + 2 + n)
            .ok_or_else(|| format!("{}: length overruns buffer", what))?;
        let len = octets
            .iter()
            .fold(0usize, |l, &b| (l << 8) | usize::from(b));
        if len < 0x80 || octets[0] == 0 {
            return Err(format!("{}: non-minimal DER length encoding", what));
        }
        (len, 2 + n)
    };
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

/// Dotted OBJECT IDENTIFIER (X.690 8.19): base-128 subidentifiers, the first one combining the
/// first two arcs.
fn der_oid_string(content: &[u8]) -> Result<String, String> {
    let mut subids: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    let mut open = false;
    for &b in content {
        if v > u64::MAX >> 7 {
            return Err("OBJECT IDENTIFIER arc does not fit in 64 bits".into());
        }
        v = (v << 7) | u64::from(b & 0x7f);
        open = b & 0x80 != 0;
        if !open {
            subids.push(v);
            v = 0;
        }
    }
    let Some(&first) = subids.first() else {
        return Err("OBJECT IDENTIFIER is empty".into());
    };
    if open {
        return Err("OBJECT IDENTIFIER ends inside a subidentifier".into());
    }
    let (a, b) = match first {
        0..=39 => (0, first),
        40..=79 => (1, first - 40),
        _ => (2, first - 80),
    };
    let arcs: Vec<String> = [a, b]
        .into_iter()
        .chain(subids[1..].iter().copied())
        .map(|n| n.to_string())
        .collect();
    Ok(arcs.join("."))
}

fn der_is_sorted(buf: &[u8], children: &[DerEl]) -> bool {
    children
        .windows(2)
        .all(|w| der_cmp(w[0].raw(buf), w[1].raw(buf)) != Ordering::Greater)
}

fn der_utf8<'a>(buf: &'a [u8], el: &DerEl, what: &str) -> Result<&'a str, String> {
    std::str::from_utf8(el.content(buf))
        .map_err(|e| format!("{} is not valid UTF-8 (offset {})", what, e.valid_up_to()))
}

/// Strictly decode an X.500 directory entry produced by [`encode_x500`] (catalog `E-4509`).
pub fn decode_x500(input: &str) -> Result<JsonValue, CodecError> {
    let fail = |m: String| ("E-4509", m);
    if let Some(at) = first_non_ascii(input) {
        return Err(fail(format!(
            "X.500 directory entry armour must be 7-bit ASCII; byte {} is not.",
            at
        )));
    }
    let normalised = input.replace("\r\n", "\n");
    let armour = || {
        fail(
            "Missing -----BEGIN/END X.500 DIRECTORY ENTRY----- armour, DN: line or blank separator."
                .to_string(),
        )
    };
    let rest = normalised
        .trim()
        .strip_prefix(X500_BEGIN)
        .ok_or_else(armour)?;
    let nl = rest.find('\n').ok_or_else(armour)?;
    let dn_line = &rest[..nl];
    let rest = rest[nl..].strip_prefix("\n\n").ok_or_else(armour)?;
    let body = rest.strip_suffix(X500_END).ok_or_else(armour)?;
    let lines: Vec<&str> = body.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let last = i + 1 == lines.len();
        if line.is_empty() || line.len() > X500_LINE || (!last && line.len() != X500_LINE) {
            return Err(fail(format!(
                "Armour line {} has {} characters; base64 lines must be exactly {} (the last one 1..{}).",
                i + 1,
                line.len(),
                X500_LINE,
                X500_LINE
            )));
        }
        if let Some(c) = line
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
        {
            return Err(fail(format!(
                "Armour line {} contains {:?}, which is not in the base64 alphabet.",
                i + 1,
                c
            )));
        }
    }
    let der = base64_decode(&lines.concat())
        .map_err(|e| fail(format!("Armour body is not valid base64: {}", e)))?;
    decode_x500_der(&der, dn_line).map_err(fail)
}

fn decode_x500_der(der: &[u8], dn_line: &str) -> Result<JsonValue, String> {
    let top = der_read(der, 0, Some(0x30), "DirectoryEntry")?;
    if top.end != der.len() {
        return Err("trailing bytes after DirectoryEntry".into());
    }
    let children = der_parse_children(der, top.start, top.end, "DirectoryEntry")?;
    let [name_el, attrs_el] = children[..] else {
        return Err("DirectoryEntry must be SEQUENCE { Name, Attributes }".into());
    };
    if name_el.tag != 0x30 || attrs_el.tag != 0x30 {
        return Err("Name and Attributes must be SEQUENCEs".into());
    }

    let mut rdns: Vec<(&str, &str)> = Vec::new();
    for set in der_parse_children(der, name_el.start, name_el.end, "RDNSequence")? {
        if set.tag != 0x31 {
            return Err("RelativeDistinguishedName must be a SET".into());
        }
        let avas = der_parse_children(der, set.start, set.end, "RDN")?;
        let [ava] = avas[..] else {
            return Err(
                "multi-valued RDNs are not approved by the Directory Management Domain".into(),
            );
        };
        let tv = der_parse_children(der, ava.start, ava.end, "AttributeTypeAndValue")?;
        if tv.len() < 2 || tv[0].tag != 0x06 {
            return Err("AttributeTypeAndValue must be { OID, value }".into());
        }
        let (oid_el, val_el) = (tv[0], tv[1]);
        let oid = der_oid_string(oid_el.content(der))?;
        let ty = X500_OID
            .iter()
            .find(|(_, o)| *o == oid)
            .map(|(n, _)| *n)
            .filter(|n| X500_RDN_ORDER.contains(n))
            .ok_or_else(|| format!("unexpected RDN attribute {}", oid))?;
        if ty == "C" {
            let cc = val_el.content(der);
            if val_el.tag != 0x13 || cc.len() != 2 || !cc.iter().all(u8::is_ascii_uppercase) {
                return Err(
                    "countryName must be a 2-letter PrintableString (X.520 ub-country-code)".into(),
                );
            }
        }
        rdns.push((ty, der_utf8(der, &val_el, ty)?));
    }
    let order: Vec<&str> = rdns.iter().map(|(t, _)| *t).collect();
    if order != X500_RDN_ORDER {
        return Err(format!(
            "RDNSequence must be C, O, OU, CN (got {})",
            order.join(", ")
        ));
    }
    let [(_, c), (_, o), (_, ou), (_, cn)] = rdns[..] else {
        return Err("RDNSequence must be C, O, OU, CN".into());
    };
    let dn = format!("CN={}, OU={}, O={}, C={}", cn, ou, o, c);
    if dn_line != dn {
        return Err(format!(
            "DN: line '{}' does not match the encoded name '{}'",
            dn_line, dn
        ));
    }

    let mut serial: Option<&str> = None;
    let mut chunks: Option<Vec<(u32, &str)>> = None;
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
        let oid = der_oid_string(oid_el.content(der))?;
        if oid == OID_SERIAL_NUMBER {
            let [v] = values[..] else {
                return Err("serialNumber must have exactly one value".into());
            };
            let printable = v.content(der).iter().all(u8::is_ascii_alphanumeric);
            if v.tag != 0x13 || !printable || serial.is_some() {
                return Err("serialNumber must be a single PrintableString of hex digits".into());
            }
            serial = Some(der_utf8(der, &v, "serialNumber")?);
        } else if oid == OID_DESCRIPTION {
            if chunks.is_some() {
                return Err("description attribute appears more than once".into());
            }
            let mut list = Vec::with_capacity(values.len());
            for v in &values {
                if v.tag != 0x0c {
                    return Err("description values must be UTF8String".into());
                }
                let t = der_utf8(der, v, "description value")?;
                if t.chars().count() > X500_UB_DESCRIPTION {
                    return Err(format!(
                        "description value exceeds ub-description ({})",
                        X500_UB_DESCRIPTION
                    ));
                }
                let tb = t.as_bytes();
                if tb.len() < 5 || !tb[..4].iter().all(u8::is_ascii_digit) || tb[4] != b' ' {
                    return Err("description value lacks the NNNN sequence prefix".into());
                }
                let seq: u32 = t[..4].parse().unwrap_or(0);
                list.push((seq, &t[5..]));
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
    if serial != crc || cn != format!("Payload {}", crc) {
        return Err(format!(
            "serialNumber {} / CN '{}' do not match the payload CRC-16 {}",
            serial, cn, crc
        ));
    }
    parse_standard_json(&json).map_err(|e| format!("X.500 entry invalid: {}", e))
}

// ============================================================================
// GSM 03.40 SMS-SUBMIT PDUs over an AT modem session (E-4510)
// ============================================================================

/// GSM 03.38 default alphabet, indexed by septet value.
const GSM7_BASIC: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
/// GSM 03.38 extension table (reached through the 0x1B escape septet).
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
/// Septets per concatenated GSM 7-bit part (160 minus the 7 septets the 6-octet UDH occupies).
const GSM7_PART_SEPTETS: usize = 153;
/// UCS-2 units per concatenated part (140 octets minus the 6-octet UDH, halved).
const UCS2_PART_UNITS: usize = 67;
const GSM_MAX_PARTS: usize = 255;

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

/// Pack septets LSB-first starting `bit_offset` bits into the user data (GSM 03.38 6.1.2.1);
/// the returned octets start at octet `bit_offset / 8`.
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
/// packing (with escape table) when possible, otherwise UCS-2. The output is pure ASCII.
pub fn encode_gsm_sms(val: &JsonValue) -> Result<String, CodecError> {
    let text = emit_standard_json(val);
    // (user data after the UDH, UDL contribution) per part
    let mut bodies: Vec<(Vec<u8>, usize)> = Vec::new();
    let ucs2 = match gsm7_units(&text) {
        Some(units) => {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut cur: Vec<u8> = Vec::new();
            for u in units {
                if cur.len() + u.len() > GSM7_PART_SEPTETS {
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
            // UCS-2 lengths are counted in 16-bit units; a surrogate pair never straddles parts.
            let mut parts: Vec<Vec<u16>> = Vec::new();
            let mut cur: Vec<u16> = Vec::new();
            let mut buf = [0u16; 2];
            for ch in text.chars() {
                let units = ch.encode_utf16(&mut buf);
                if cur.len() + units.len() > UCS2_PART_UNITS {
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
    if bodies.len() > GSM_MAX_PARTS {
        return Err((
            "E-4510",
            format!(
                "payload needs {} SMS parts; concatenated SMS stops at {}",
                bodies.len(),
                GSM_MAX_PARTS
            ),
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

/// Reads the octets of one PDU in order, naming the field that is missing when it runs out.
struct PduReader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> PduReader<'a> {
    fn octet(&mut self, field: &str) -> Result<u8, String> {
        Ok(self.take(1, field)?[0])
    }
    fn take(&mut self, n: usize, field: &str) -> Result<&'a [u8], String> {
        let s = self
            .b
            .get(self.p..self.p + n)
            .ok_or_else(|| format!("PDU truncated: it ends before {}", field))?;
        self.p += n;
        Ok(s)
    }
    fn rest(&self) -> &'a [u8] {
        &self.b[self.p..]
    }
}

/// One decoded SMS-SUBMIT part: concatenation header and its text as UTF-16 units (UCS-2 is
/// defined in 16-bit units, and every GSM 7-bit character lies in the BMP).
struct SmsPart {
    dcs: u8,
    reference: u8,
    total: u8,
    seq: u8,
    units: Vec<u16>,
}

fn decode_submit_pdu(b: &[u8], declared: &str) -> Result<SmsPart, String> {
    let mut r = PduReader { b, p: 0 };
    let smsc_len = r.octet("the SMSC length")?;
    r.take(usize::from(smsc_len), "the end of the SMSC address")?;
    let tpdu_len = r.rest().len();
    if declared.parse::<usize>().ok() != Some(tpdu_len) {
        return Err(format!(
            "AT+CMGS={} but the TPDU has {} octets",
            declared, tpdu_len
        ));
    }
    let fo = r.octet("the first octet (TP-MTI)")?;
    if fo & 0x03 != 0x01 {
        return Err("TP-MTI is not SMS-SUBMIT".into());
    }
    if fo & 0x18 != 0 {
        return Err("TP-VPF must be 0 (validity periods require a CAB ticket)".into());
    }
    let udhi = fo & 0x40 != 0;
    r.octet("TP-MR")?;
    let da_digits = usize::from(r.octet("the TP-DA length")?);
    let toa = r.octet("the TP-DA type of address")?;
    let da: String = r
        .take(da_digits.div_ceil(2), "the end of TP-DA")?
        .iter()
        .flat_map(|o| [o & 0x0f, o >> 4])
        .take(da_digits)
        .map(|n| char::from_digit(u32::from(n), 16).unwrap_or('?'))
        .collect::<String>()
        .to_uppercase();
    if toa != 0x81 {
        return Err(format!(
            "TP-DA type of address 0x{:02X} is not 0x81 (national number, ISDN plan)",
            toa
        ));
    }
    if da != GSM_DA {
        return Err(format!(
            "destination {} is not the approved short code {}",
            da, GSM_DA
        ));
    }
    if r.octet("TP-PID")? != 0x00 {
        return Err("TP-PID must be 0x00".into());
    }
    let dcs = r.octet("TP-DCS")?;
    if !matches!(dcs, 0x00 | 0x08) {
        return Err(format!(
            "TP-DCS 0x{:02X} is neither GSM 7-bit (0x00) nor UCS-2 (0x08)",
            dcs
        ));
    }
    let udl = usize::from(r.octet("TP-UDL")?);
    let ud = r.rest();
    let &[0x05, 0x00, 0x03, reference, total, seq, ..] = ud else {
        return Err("missing 8-bit concatenation UDH (05 00 03 ref total seq)".into());
    };
    if !udhi {
        return Err("TP-UDHI is not set although user data starts with a UDH".into());
    }
    if seq < 1 || seq > total {
        return Err(format!("part sequence {} outside 1..{}", seq, total));
    }
    let units = if dcs == 0x00 {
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
        let basic = gsm7_basic_table();
        let septets = unpack_septets(ud, udl - 7, 49)?;
        let mut units = Vec::with_capacity(septets.len());
        let mut it = septets.into_iter();
        while let Some(v) = it.next() {
            let ch = if v == GSM_ESC {
                it.next()
                    .and_then(|e| GSM7_EXT.iter().find(|(_, c)| *c == e))
                    .map(|(ch, _)| *ch)
                    .ok_or_else(|| {
                        "escape sequence split across parts or unknown extension character"
                            .to_string()
                    })?
            } else {
                basic[usize::from(v)]
            };
            units.push(ch as u16); // the whole GSM 03.38 repertoire is in the BMP
        }
        units
    } else {
        if udl != ud.len() {
            return Err(format!(
                "UCS-2 user data is {} octets but TP-UDL declares {}",
                ud.len(),
                udl
            ));
        }
        if (udl - 6) % 2 != 0 {
            return Err(format!(
                "UCS-2 text after the UDH is {} octets, not a whole number of 16-bit characters",
                udl - 6
            ));
        }
        ud[6..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&p| u16::from_be_bytes(p))
            .collect()
    };
    Ok(SmsPart {
        dcs,
        reference,
        total,
        seq,
        units,
    })
}

fn decode_gsm_session(lines: &[&str]) -> Result<JsonValue, String> {
    let mut parts: BTreeMap<u8, Vec<u16>> = BTreeMap::new();
    // (reference, total, data coding scheme) agreed by every part
    let mut header: Option<(u8, u8, u8)> = None;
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
        let pdu: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| (hex_val(hi) << 4) | hex_val(lo))
            .collect();
        let part = decode_submit_pdu(&pdu, declared)?;
        match header {
            None => header = Some((part.reference, part.total, part.dcs)),
            Some((_, _, dcs)) if dcs != part.dcs => {
                return Err("mixed data coding schemes across parts".into())
            }
            Some((reference, total, _)) if (reference, total) != (part.reference, part.total) => {
                return Err("parts disagree on concatenation reference or total".into())
            }
            Some(_) => {}
        }
        if parts.insert(part.seq, part.units).is_some() {
            return Err(format!("duplicate part sequence {}", part.seq));
        }
        i += 1;
    }
    let Some((reference, total, _)) = header else {
        return Err("no AT+CMGS parts in session".into());
    };
    if parts.len() != usize::from(total) {
        return Err(format!(
            "concatenated message incomplete: received {} of {} parts",
            parts.len(),
            total
        ));
    }
    let units: Vec<u16> = parts.into_values().flatten().collect();
    let text = String::from_utf16(&units)
        .map_err(|_| "UCS-2 user data contains an unpaired surrogate".to_string())?;
    if (crc16_ccitt(text.as_bytes()) & 0xff) as u8 != reference {
        return Err("concatenation reference does not match payload checksum".into());
    }
    parse_standard_json(&text).map_err(|e| format!("SMS payload invalid: {}", e))
}

/// Value of an uppercase hex digit (callers have validated the alphabet).
fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        _ => b - b'A' + 10,
    }
}

// ============================================================================
// NMT-450 DTMF data call (E-4511)
// ============================================================================

const NMT_CHANNELS: u16 = 180;

/// Encode a `JsonValue` as an NMT-450 data call: the UTF-8 JSON as 3-digit DTMF octets in
/// 16-octet frames separated by `*`, CRC-16 trailer, and a CRC-derived traffic channel.
pub fn encode_nmt450(val: &JsonValue) -> String {
    let json = emit_standard_json(val);
    let bytes = json.as_bytes();
    let crc = crc16_ccitt(bytes);
    let channel = (crc % NMT_CHANNELS) + 1;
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
    let Some((exchange, area)) = rest.split_once(" AREA:") else {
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
    if let Some(at) = first_non_ascii(input) {
        return err(format!(
            "NMT-450 call transcript must be 7-bit ASCII; byte {} is not.",
            at
        ));
    }
    let normalised = input.replace("\r\n", "\n");
    let lines: Vec<&str> = normalised.trim_end_matches('\n').split('\n').collect();
    let line = |i: usize| lines.get(i).copied().unwrap_or("");
    if !nmt_header_ok(line(0)) {
        return err("First line must be 'NMT450 MTX:<exchange> AREA:<traffic area>'.".into());
    }
    let Some((ch, ch_num)) = line(1)
        .strip_prefix("CH:")
        .filter(|c| all_digits(c))
        .and_then(|c| Some((c, c.parse::<u16>().ok()?)))
        .filter(|(_, n)| (1..=NMT_CHANNELS).contains(n))
    else {
        return err("Channel must be CH:1..180 (NMT-450 25 kHz raster).".into());
    };
    if !line(2).strip_prefix("ATDT ").is_some_and(all_digits) {
        return err("Missing ATDT dial line.".into());
    }
    if line(3) != "CONNECT 1200/NMT" {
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
    if line(6) != "NO CARRIER" || lines.len() != 7 {
        return err("Call must end with NO CARRIER (and nothing after it).".into());
    }
    let mut bytes = Vec::new();
    for frame in dtmf.split('*') {
        if frame.is_empty() || frame.len() % 3 != 0 || frame.len() > 48 {
            return err("Each DTMF frame must be 1..16 octets of exactly 3 digits.".into());
        }
        for digits in frame.as_bytes().as_chunks::<3>().0 {
            let v = digits
                .iter()
                .fold(0u16, |v, d| v * 10 + u16::from(d - b'0'));
            let Ok(octet) = u8::try_from(v) else {
                return err(format!("DTMF octet {:03} exceeds 255.", v));
            };
            bytes.push(octet);
        }
    }
    let crc = crc16_ccitt(&bytes);
    if format!("{:04X}", crc) != declared {
        return err(format!(
            "CRC mismatch: declared {}, computed {:04X} (fading on the 450 MHz band).",
            declared, crc
        ));
    }
    let assigned = (crc % NMT_CHANNELS) + 1;
    if assigned != ch_num {
        return err(format!(
            "Payload checksum assigns channel {}, call used CH:{}.",
            assigned, ch
        ));
    }
    let json = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            return err(format!(
                "NMT payload is not valid UTF-8 (octet {} of the DTMF stream).",
                e.utf8_error().valid_up_to()
            ))
        }
    };
    parse_standard_json(&json).map_err(|e| ("E-4511", format!("NMT payload JSON invalid: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str =
        r#"{"order_id":1999,"customer":"Acme Corp","total":42.95,"priority":true}"#;

    /// Payloads exercising every framing: single/multi-chunk X.500 descriptions, GSM 7-bit and
    /// UCS-2, single- and multi-part SMS, single- and multi-frame DTMF.
    fn payloads() -> Vec<String> {
        vec![
            SAMPLE.to_string(),
            "{}".to_string(),
            "[]".to_string(),
            "null".to_string(),
            r#"{"greeting":"Hyvää päivää €"}"#.to_string(),
            r#"{"emoji":"🚀 Grüße 漢字 Ω","n":[1,2,3]}"#.to_string(),
            r#"{"a":{"b":[1,2,{"c":null}],"d":false},"e":[[],{}],"f":-0.5,"g":"x"}"#.to_string(),
            r#"{"s":"tab\t nl\n q\" bs\\ c\u0001 b\b f\f","ext":"{[^~|]}€"}"#.to_string(),
            r#"{"b":1,"2":2,"1":3,"a":4,"a":5,"10":0,"01":7}"#.to_string(),
            format!(r#"{{"log":"{}","seq":[0,1.5,3]}}"#, "ESB99 ".repeat(300)),
            format!(r#"{{"txt":"{}"}}"#, "Ωμέγα漢字🚀".repeat(40)),
        ]
    }

    fn parse(s: &str) -> JsonValue {
        parse_standard_json(s).expect("test JSON")
    }

    /// Deterministic xorshift32 for the fuzz loops.
    struct Rng(u32);
    impl Rng {
        fn next(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 17;
            self.0 ^= self.0 << 5;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            self.next() as usize % n.max(1)
        }
    }

    /// Truncate, replace, insert or delete characters, or emit random bytes (lossily decoded).
    fn mutate(seed: &str, trial: usize, r: &mut Rng) -> String {
        const ALPHABET: &[u8] = b"0123456789ABCDEF*#:=+/ \n\r\x1a-NMTCSGQ";
        let mut b = seed.as_bytes().to_vec();
        match trial % 5 {
            0 => b.truncate(r.below(b.len() + 1)),
            1 => {
                for _ in 0..1 + r.below(6) {
                    let i = r.below(b.len());
                    b[i] = ALPHABET[r.below(ALPHABET.len())];
                }
            }
            2 => {
                let i = r.below(b.len() + 1);
                b.insert(i, ALPHABET[r.below(ALPHABET.len())]);
            }
            3 => {
                if !b.is_empty() {
                    b.remove(r.below(b.len()));
                }
            }
            _ => b = (0..r.below(400)).map(|_| r.next() as u8).collect(),
        }
        String::from_utf8_lossy(&b).into_owned()
    }

    /// The JSON text as the codecs carry it.
    fn carried(v: &JsonValue) -> String {
        emit_standard_json(v)
    }

    #[test]
    fn all_codecs_round_trip() {
        for p in payloads() {
            let v = parse(&p);
            let want = carried(&v);
            let x500 = decode_x500(&encode_x500(&v)).unwrap_or_else(|e| panic!("x500 {p}: {e:?}"));
            let gsm = decode_gsm_sms(&encode_gsm_sms(&v).unwrap())
                .unwrap_or_else(|e| panic!("gsm {p}: {e:?}"));
            let nmt =
                decode_nmt450(&encode_nmt450(&v)).unwrap_or_else(|e| panic!("nmt {p}: {e:?}"));
            for (name, got) in [("x500", x500), ("gsm", gsm), ("nmt", nmt)] {
                assert_eq!(carried(&got), want, "{name} {p}");
            }
        }
    }

    #[test]
    fn payload_json_keeps_document_order_duplicates_and_escapes() {
        let v = parse(r#"{"b":1,"2":2,"1":3,"a":4,"a":5,"s":"\b\f\u0001"}"#);
        let want = r#"{"b":1,"2":2,"1":3,"a":4,"a":5,"s":"\u0008\u000c\u0001"}"#;
        let nmt = encode_nmt450(&v);
        let dtmf = nmt.lines().nth(4).unwrap();
        let digits: String = dtmf[5..dtmf.len() - 1].replace('*', "");
        let bytes: Vec<u8> = digits
            .as_bytes()
            .chunks(3)
            .map(|d| std::str::from_utf8(d).unwrap().parse::<u8>().unwrap())
            .collect();
        assert_eq!(String::from_utf8(bytes).unwrap(), want);
        assert_eq!(carried(&decode_x500(&encode_x500(&v)).unwrap()), want);
    }

    /// Regression vectors for the canonical sample (no floats with exponents, no duplicate keys,
    /// so the carried JSON equals the input text).
    #[test]
    fn known_answer_vectors() {
        let v = parse(SAMPLE);
        assert_eq!(
            encode_x500(&v),
            "-----BEGIN X.500 DIRECTORY ENTRY-----\nDN: CN=Payload 531A, OU=Middleware Directory, O=API Mystifier ESB99, C=FI\n\nMIHKMGExCzAJBgNVBAYTAkZJMRwwGgYDVQQKDBNBUEkgTXlzdGlmaWVyIEVTQjk5\nMR0wGwYDVQQLDBRNaWRkbGV3YXJlIERpcmVjdG9yeTEVMBMGA1UEAwwMUGF5bG9h\nZCA1MzFBMGUwDQYDVQQFMQYTBDUzMUEwVAYDVQQNMU0MSzAwMDEgeyJvcmRlcl9p\nZCI6MTk5OSwiY3VzdG9tZXIiOiJBY21lIENvcnAiLCJ0b3RhbCI6NDIuOTUsInBy\naW9yaXR5Ijp0cnVlfQ==\n-----END X.500 DIRECTORY ENTRY-----\n"
        );
        assert_eq!(
            encode_gsm_sms(&v).unwrap(),
            "AT+CMGF=0\rAT+CSMS=0\rAT+CMGS=80\r00410005819199F000004F0500031A01013628D15B4E2ECB2369B24817CBE5722CD1B83EA7BFDB65B948270A8EDB65D0F02D878B5822FA9B1E668B7434992B576389E0F2F45B9EA6E7453ABABC5EDEA400\u{1a}\r"
        );
        assert_eq!(
            encode_nmt450(&v),
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:35\nATDT 019990\nCONNECT 1200/NMT\nDTMF:123034111114100101114095105100034058049057057057*044034099117115116111109101114034058034065099109*101032067111114112034044034116111116097108034058*052050046057053044034112114105111114105116121034*058116114117101125#\nCRC:531A\nNO CARRIER\n"
        );
    }

    // ───────────── X.500 / DER (E-4509) ─────────────

    #[test]
    fn der_primitives_follow_x690() {
        // Definite lengths: short form below 128, otherwise minimal long form.
        assert_eq!(der_len(0), [0x00]);
        assert_eq!(der_len(127), [0x7f]);
        assert_eq!(der_len(128), [0x81, 0x80]);
        assert_eq!(der_len(255), [0x81, 0xff]);
        assert_eq!(der_len(256), [0x82, 0x01, 0x00]);
        assert_eq!(der_len(65536), [0x83, 0x01, 0x00, 0x00]);
        // OBJECT IDENTIFIERs, including multi-octet arcs (rsadsi, 1.2.840.113549).
        assert_eq!(der_oid("2.5.4.3"), [0x06, 0x03, 0x55, 0x04, 0x03]);
        assert_eq!(
            der_oid("1.2.840.113549"),
            [0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]
        );
        assert_eq!(
            der_oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]).unwrap(),
            "1.2.840.113549"
        );
        assert_eq!(der_oid_string(&[0x55, 0x04, 0x0d]).unwrap(), "2.5.4.13");
        assert_eq!(der_oid_string(&[0x88, 0x37]).unwrap(), "2.999");
        assert!(der_oid_string(&[]).unwrap_err().contains("empty"));
        assert!(der_oid_string(&[0x55, 0x84])
            .unwrap_err()
            .contains("ends inside"));
        assert!(der_oid_string(&[
            0x55, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
        ])
        .unwrap_err()
        .contains("64 bits"));
        // SET OF sorts by encoding; a shorter prefix sorts first.
        let set = der_set_of(vec![
            vec![0x0c, 0x01, 0x62],
            vec![0x0c, 0x01, 0x61],
            vec![0x0c],
        ]);
        assert_eq!(set, [0x31, 0x07, 0x0c, 0x0c, 0x01, 0x61, 0x0c, 0x01, 0x62]);
    }

    #[test]
    fn x500_splits_descriptions_within_ub_description() {
        let long = format!(r#"{{"k":"{}"}}"#, "Ω".repeat(2500));
        let entry = encode_x500(&parse(&long));
        assert_eq!(carried(&decode_x500(&entry).unwrap()), long);
        let body: String = entry
            .lines()
            .skip(3)
            .take_while(|l| !l.starts_with("-----"))
            .collect();
        let der = base64_decode(&body).unwrap();
        // Three UTF8String descriptions "0001 ", "0002 ", "0003 ", each ≤ 1024 characters.
        let text = String::from_utf8_lossy(&der);
        assert!(text.contains("0001 ") && text.contains("0002 ") && text.contains("0003 "));
        assert!(entry.lines().skip(3).all(|l| l.len() <= X500_LINE));
    }

    #[test]
    fn x500_accepts_crlf_and_surrounding_whitespace() {
        let entry = encode_x500(&parse(SAMPLE)).replace('\n', "\r\n");
        let v = decode_x500(&format!(" \r\n\t{}\r\n\r\n", entry)).unwrap();
        assert_eq!(carried(&v), SAMPLE);
    }

    fn x500_err(input: &str) -> String {
        let (code, msg) = decode_x500(input).expect_err("must be rejected");
        assert_eq!(code, "E-4509", "{msg}");
        msg
    }

    /// PEM-like armour around arbitrary DER, with the given DN: line.
    fn armour(der: &[u8], dn: &str) -> String {
        let b64 = base64_encode(der);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(X500_LINE)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!("{}{}\n\n{}{}\n", X500_BEGIN, dn, lines.join("\n"), X500_END)
    }

    fn rdn(ty: &str, tag: u8, v: &[u8]) -> Vec<u8> {
        der_set_of(vec![der_seq(&[der_oid(x500_oid(ty)), der_tlv(tag, v)])])
    }

    /// An entry built from parts, so single fields can be tampered with.
    struct Entry {
        rdns: Vec<Vec<u8>>,
        attrs: Vec<Vec<u8>>,
        dn: String,
    }

    impl Entry {
        fn new(json: &str) -> Self {
            let crc = crc_hex(json.as_bytes());
            Entry {
                rdns: vec![
                    rdn("C", 0x13, b"FI"),
                    rdn("O", 0x0c, b"API Mystifier ESB99"),
                    rdn("OU", 0x0c, b"Middleware Directory"),
                    rdn("CN", 0x0c, format!("Payload {crc}").as_bytes()),
                ],
                attrs: vec![
                    Self::serial(crc.as_bytes()),
                    Self::description(vec![der_tlv(0x0c, format!("0001 {json}").as_bytes())]),
                ],
                dn: format!(
                    "CN=Payload {crc}, OU=Middleware Directory, O=API Mystifier ESB99, C=FI"
                ),
            }
        }
        fn serial(v: &[u8]) -> Vec<u8> {
            der_seq(&[
                der_oid(OID_SERIAL_NUMBER),
                der_set_of(vec![der_tlv(0x13, v)]),
            ])
        }
        fn description(values: Vec<Vec<u8>>) -> Vec<u8> {
            der_seq(&[der_oid(OID_DESCRIPTION), der_set_of(values)])
        }
        fn der(&self) -> Vec<u8> {
            der_seq(&[der_seq(&self.rdns), der_seq(&self.attrs)])
        }
        fn text(&self) -> String {
            armour(&self.der(), &self.dn)
        }
        fn err(&self) -> String {
            x500_err(&self.text())
        }
    }

    #[test]
    fn x500_entry_builder_matches_encoder() {
        let json = r#"{"ok":1}"#;
        assert_eq!(Entry::new(json).text(), encode_x500(&parse(json)));
    }

    #[test]
    fn x500_rejects_bad_armour() {
        let good = encode_x500(&parse(SAMPLE));
        assert!(x500_err(&good.replace("CN=Payload", "CN=Päyload")).contains("7-bit ASCII"));
        for bad in [
            good.replace("X.500 DIRECTORY", "X.509 DIRECTORY"),
            good.replace("DN: ", "DN:"),
            good.replacen("C=FI\n\n", "C=FI\n", 1),
            good.replace("-----END X.500 DIRECTORY ENTRY-----", "-----END-----"),
        ] {
            assert!(x500_err(&bad).contains("armour"), "{bad}");
        }
        let lines: Vec<&str> = good.lines().collect();
        let rewrapped = format!(
            "{}\n{}\n\n{}{}\n",
            lines[0],
            lines[1],
            lines[3..lines.len() - 1].concat(),
            X500_END
        );
        assert!(x500_err(&rewrapped).contains("must be exactly 64"));
        let blank = good.replace("\n\nMIH", "\n\n\nMIH");
        assert!(x500_err(&blank).contains("Armour line 1 has 0 characters"));
        assert!(x500_err(&good.replacen("MIHK", "MIH!", 1)).contains("base64 alphabet"));
        let after_pad = good.replace("fQ==", "fQ==QUFB");
        assert!(x500_err(&after_pad).contains("not valid base64"));
        let bad_len = good.replace("fQ==", "fQ=");
        assert!(x500_err(&bad_len).contains("not valid base64"));
    }

    #[test]
    fn x500_rejects_malformed_der() {
        let dn = Entry::new("{}").dn;
        let der_err = |der: &[u8]| x500_err(&armour(der, &dn));
        assert!(der_err(&[0x30]).contains("truncated DirectoryEntry"));
        assert!(der_err(&[0x31, 0x00]).contains("expected tag 0x30, got 0x31"));
        assert!(der_err(&[0x30, 0x80]).contains("unsupported length form"));
        assert!(der_err(&[0x30, 0x84, 0, 0, 0, 1]).contains("unsupported length form"));
        assert!(der_err(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).contains("non-minimal"));
        assert!(der_err(&[0x30, 0x82, 0x00, 0x90]).contains("non-minimal"));
        assert!(der_err(&[0x30, 0x82, 0x01]).contains("length overruns buffer"));
        assert!(der_err(&[0x30, 0x05, 0x30, 0x00]).contains("length overruns buffer"));
        assert!(der_err(&[0x30, 0x00, 0x00]).contains("trailing bytes"));
        assert!(der_err(&[0x30, 0x02, 0x30, 0x00]).contains("SEQUENCE { Name, Attributes }"));
        assert!(der_err(&[0x30, 0x04, 0x30, 0x00, 0x31, 0x00]).contains("must be SEQUENCEs"));
        assert!(
            der_err(&[0x30, 0x06, 0x30, 0x02, 0x30, 0x00, 0x30, 0x00]).contains("must be a SET")
        );
        let child = [0x30, 0x08, 0x30, 0x02, 0x31, 0x03, 0x30, 0x02, 0x00, 0x00];
        assert!(der_err(&child).contains("child overruns parent"));
    }

    #[test]
    fn x500_rejects_bad_names() {
        let json = r#"{"ok":1}"#;
        let with_rdn = |i: usize, r: Vec<u8>| {
            let mut e = Entry::new(json);
            e.rdns[i] = r;
            e.err()
        };
        let two = der_set_of(vec![
            der_seq(&[der_oid("2.5.4.6"), der_tlv(0x13, b"FI")]),
            der_seq(&[der_oid("2.5.4.6"), der_tlv(0x13, b"SE")]),
        ]);
        assert!(with_rdn(0, two).contains("multi-valued RDNs"));
        let no_value = der_set_of(vec![der_seq(&[der_oid("2.5.4.6")])]);
        assert!(with_rdn(0, no_value).contains("{ OID, value }"));
        let not_oid = der_set_of(vec![der_seq(&[der_tlv(0x13, b"FI"), der_tlv(0x13, b"FI")])]);
        assert!(with_rdn(0, not_oid).contains("{ OID, value }"));
        let empty_oid = der_set_of(vec![der_seq(&[der_tlv(0x06, b""), der_tlv(0x13, b"FI")])]);
        assert!(with_rdn(0, empty_oid).contains("OBJECT IDENTIFIER is empty"));
        assert!(with_rdn(0, rdn("serialNumber", 0x13, b"FI"))
            .contains("unexpected RDN attribute 2.5.4.5"));
        assert!(with_rdn(0, rdn("C", 0x0c, b"FI")).contains("countryName"));
        assert!(with_rdn(0, rdn("C", 0x13, b"FIN")).contains("countryName"));
        assert!(with_rdn(0, rdn("C", 0x13, b"fi")).contains("countryName"));
        assert!(with_rdn(1, rdn("O", 0x0c, b"API \xff")).contains("O is not valid UTF-8"));
        let mut e = Entry::new(json);
        e.rdns.swap(0, 1);
        assert!(e
            .err()
            .contains("RDNSequence must be C, O, OU, CN (got O, C, OU, CN)"));
        let mut e = Entry::new(json);
        e.rdns.pop();
        assert!(e.err().contains("(got C, O, OU)"));
        let mut e = Entry::new(json);
        e.dn = e.dn.replace("C=FI", "C=SE");
        assert!(e.err().contains("does not match the encoded name"));
    }

    #[test]
    fn x500_rejects_bad_attributes() {
        let json = r#"{"ok":1}"#;
        let crc = crc_hex(json.as_bytes());
        let with_attrs = |attrs: Vec<Vec<u8>>| {
            let mut e = Entry::new(json);
            e.attrs = attrs;
            e.err()
        };
        let good = Entry::new(json).attrs;
        let desc = |s: &str| der_tlv(0x0c, s.as_bytes());
        assert!(with_attrs(vec![der_seq(&[der_oid(OID_DESCRIPTION)])])
            .contains("{ OID, SET OF value }"));
        let unsorted = der_seq(&[
            der_oid(OID_DESCRIPTION),
            der_tlv(0x31, &[desc("0001 {\"ok\":1"), desc("0002 }")].concat()),
        ]);
        assert!(with_attrs(vec![good[0].clone(), unsorted]).contains("canonical order"));
        let unexpected = der_seq(&[der_oid("2.5.4.7"), der_set_of(vec![desc("Kouvola")])]);
        assert!(
            with_attrs(vec![good[0].clone(), good[1].clone(), unexpected])
                .contains("unexpected attribute 2.5.4.7")
        );
        assert!(with_attrs(vec![good[1].clone()]).contains("needs serialNumber and description"));
        assert!(with_attrs(vec![good[0].clone()]).contains("needs serialNumber and description"));
        let two_serials = der_seq(&[
            der_oid(OID_SERIAL_NUMBER),
            der_set_of(vec![der_tlv(0x13, crc.as_bytes()), der_tlv(0x13, b"0000")]),
        ]);
        assert!(with_attrs(vec![two_serials, good[1].clone()]).contains("exactly one value"));
        let utf8_serial = der_seq(&[der_oid(OID_SERIAL_NUMBER), der_set_of(vec![desc(&crc)])]);
        assert!(with_attrs(vec![utf8_serial, good[1].clone()]).contains("PrintableString"));
        assert!(
            with_attrs(vec![Entry::serial(b"53 1A"), good[1].clone()]).contains("PrintableString")
        );
        assert!(
            with_attrs(vec![good[0].clone(), good[1].clone(), good[1].clone()])
                .contains("more than once")
        );
        let printable = Entry::description(vec![der_tlv(0x13, b"0001 {}")]);
        assert!(with_attrs(vec![good[0].clone(), printable]).contains("must be UTF8String"));
        let invalid = Entry::description(vec![der_tlv(0x0c, b"0001 \xc3")]);
        assert!(with_attrs(vec![good[0].clone(), invalid])
            .contains("description value is not valid UTF-8"));
        let too_long = Entry::description(vec![desc(&format!("0001 {}", "x".repeat(1020)))]);
        assert!(with_attrs(vec![good[0].clone(), too_long]).contains("ub-description (1024)"));
        let no_prefix = Entry::description(vec![desc("{\"ok\":1}")]);
        assert!(with_attrs(vec![good[0].clone(), no_prefix]).contains("NNNN sequence prefix"));
        let gap = Entry::description(vec![desc("0001 {\"ok\""), desc("0003 :1}")]);
        assert!(with_attrs(vec![good[0].clone(), gap]).contains("sequence gap at 2"));
        let zero = Entry::description(vec![desc("0000 {\"ok\":1}")]);
        assert!(with_attrs(vec![good[0].clone(), zero]).contains("sequence gap at 1"));
    }

    #[test]
    fn x500_rejects_checksum_and_payload_errors() {
        let json = r#"{"ok":1}"#;
        let mut e = Entry::new(json);
        e.attrs[0] = Entry::serial(b"0000");
        assert!(e.err().contains("serialNumber 0000"));
        let mut e = Entry::new(json);
        e.rdns[3] = rdn("CN", 0x0c, b"Payload 0000");
        e.dn = e.dn.replace(&crc_hex(json.as_bytes()), "0000");
        assert!(e.err().contains("do not match the payload CRC-16"));
        let bad = r#"{"ok":}"#;
        assert!(Entry::new(bad).err().starts_with("X.500 entry invalid: "));
        // Two description values reassemble in sequence order.
        let mut e = Entry::new(json);
        e.attrs[1] = Entry::description(vec![
            der_tlv(0x0c, b"0002 :1}"),
            der_tlv(0x0c, b"0001 {\"ok\""),
        ]);
        assert_eq!(carried(&decode_x500(&e.text()).unwrap()), json);
    }

    // ───────────── GSM 03.40 SMS-SUBMIT (E-4510) ─────────────

    fn gsm_err(input: &str) -> String {
        let (code, msg) = decode_gsm_sms(input).expect_err("must be rejected");
        assert_eq!(code, "E-4510", "{msg}");
        msg
    }
    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|p| (hex_val(p[0]) << 4) | hex_val(p[1]))
            .collect()
    }
    fn reference(text: &str) -> u8 {
        (crc16_ccitt(text.as_bytes()) & 0xff) as u8
    }
    fn septets(text: &str) -> Vec<u8> {
        gsm7_units(text).expect("GSM 7-bit text").concat()
    }
    /// SMS-SUBMIT TPDU: first octet, TP-MR 0, TP-DA, TP-PID, TP-DCS, TP-UDL, user data.
    fn tpdu(fo: u8, toa: u8, da: &str, pid: u8, dcs: u8, udl: u8, ud: &[u8]) -> Vec<u8> {
        let mut t = vec![fo, 0x00, da.len() as u8, toa];
        t.extend(unhex(&semi_octets(da)));
        t.extend([pid, dcs, udl]);
        t.extend_from_slice(ud);
        t
    }
    fn udh(r: u8, total: u8, seq: u8) -> Vec<u8> {
        vec![0x05, 0x00, 0x03, r, total, seq]
    }
    fn gsm7_tpdu(sept: &[u8], r: u8, total: u8, seq: u8) -> Vec<u8> {
        let mut ud = udh(r, total, seq);
        ud.extend(pack_septets(sept, 49));
        tpdu(0x41, 0x81, GSM_DA, 0, 0x00, (7 + sept.len()) as u8, &ud)
    }
    fn ucs2_tpdu(units: &[u16], r: u8, total: u8, seq: u8) -> Vec<u8> {
        let mut ud = udh(r, total, seq);
        ud.extend(units.iter().flat_map(|u| u.to_be_bytes()));
        tpdu(0x41, 0x81, GSM_DA, 0, 0x08, ud.len() as u8, &ud)
    }
    /// An AT session carrying the TPDUs (empty SMSC) with correct AT+CMGS lengths.
    fn session(tpdus: &[Vec<u8>]) -> String {
        let mut s = String::from("AT+CMGF=0\rAT+CSMS=0\r");
        for t in tpdus {
            s += &format!("AT+CMGS={}\r00{}\u{1a}\r", t.len(), hex_encode_upper(t));
        }
        s
    }
    fn one_part(text: &str) -> String {
        session(&[gsm7_tpdu(&septets(text), reference(text), 1, 1)])
    }

    #[test]
    fn gsm7_alphabet_and_packing_follow_03_38() {
        let table = gsm7_basic_table();
        assert_eq!(table.len(), 128);
        assert_eq!(
            (table[0x00], table[0x1b], table[0x40], table[0x7f]),
            ('@', '\x1b', '¡', 'à')
        );
        assert_eq!(septets("A€{"), [0x41, 0x1b, 0x65, 0x1b, 0x28]);
        assert!(gsm7_units("漢").is_none());
        assert!(gsm7_units("\x1b").is_none());
        // Published 7-bit packing example.
        assert_eq!(
            hex_encode_upper(&pack_septets(&septets("hellohello"), 0)),
            "E8329BFD4697D9EC37"
        );
        assert_eq!(
            unpack_septets(&unhex("E8329BFD4697D9EC37"), 10, 0).unwrap(),
            septets("hellohello")
        );
        assert_eq!(semi_octets(GSM_DA), "9199F0");
    }

    #[test]
    fn gsm_session_builder_matches_encoder() {
        assert_eq!(one_part("{}"), encode_gsm_sms(&parse("{}")).unwrap());
        let text = r#"{"t":"漢"}"#;
        let units: Vec<u16> = text.encode_utf16().collect();
        assert_eq!(
            session(&[ucs2_tpdu(&units, reference(text), 1, 1)]),
            encode_gsm_sms(&parse(text)).unwrap()
        );
    }

    #[test]
    fn gsm_part_limits() {
        let parts = |s: &str| s.matches("AT+CMGS=").count();
        // 7-bit: 153 septets per part (TPDU of 150 octets when full).
        let fits = encode_gsm_sms(&JsonValue::String("a".repeat(151))).unwrap();
        assert_eq!((parts(&fits), fits.contains("AT+CMGS=150\r")), (1, true));
        assert_eq!(
            parts(&encode_gsm_sms(&JsonValue::String("a".repeat(152))).unwrap()),
            2
        );
        // UCS-2: 67 UTF-16 units per part; a surrogate pair never straddles two parts.
        let fits = encode_gsm_sms(&JsonValue::String("漢".repeat(65))).unwrap();
        assert_eq!((parts(&fits), fits.contains("AT+CMGS=150\r")), (1, true));
        assert_eq!(
            parts(&encode_gsm_sms(&JsonValue::String("漢".repeat(66))).unwrap()),
            2
        );
        let v = JsonValue::String(format!("{}🚀", "漢".repeat(65)));
        let sms = encode_gsm_sms(&v).unwrap();
        assert_eq!(parts(&sms), 2);
        assert!(sms.contains("AT+CMGS=148\r"), "66 units in part 1");
        assert_eq!(decode_gsm_sms(&sms).unwrap(), v);
        // 255 parts at most.
        let max = JsonValue::String("a".repeat(153 * 255 - 2));
        assert_eq!(parts(&encode_gsm_sms(&max).unwrap()), 255);
        let (code, msg) =
            encode_gsm_sms(&JsonValue::String("a".repeat(153 * 255 - 1))).unwrap_err();
        assert_eq!(code, "E-4510");
        assert_eq!(
            msg,
            "payload needs 256 SMS parts; concatenated SMS stops at 255"
        );
    }

    #[test]
    fn gsm_escape_units_never_split_across_parts() {
        // "\"" + 151 basic septets fill 152 septets; '{' needs 2 more, so it moves to part 2.
        let v = JsonValue::String(format!("{}{{", "a".repeat(151)));
        let sms = encode_gsm_sms(&v).unwrap();
        assert_eq!(sms.matches("AT+CMGS=").count(), 2);
        assert_eq!(decode_gsm_sms(&sms).unwrap(), v);
    }

    #[test]
    fn gsm_accepts_parts_in_any_order() {
        let v = JsonValue::String("ESB99 ".repeat(60));
        let sms = encode_gsm_sms(&v).unwrap();
        let mut lines: Vec<&str> = sms.split('\r').filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2 + 2 * 3);
        let (first, last) = (lines[2..4].to_vec(), lines[6..8].to_vec());
        lines.splice(2..4, last);
        lines.splice(6..8, first);
        assert_eq!(decode_gsm_sms(&lines.join("\r")).unwrap(), v);
    }

    #[test]
    fn gsm_rejects_bad_session_framing() {
        let good = one_part("{}");
        assert!(
            gsm_err(&good.replace("AT+CMGF=0", "AT+CMGF=1")).contains("must start with AT+CMGF=0")
        );
        assert!(gsm_err(&good.replace("AT+CMGS=", "AT+CMGW="))
            .contains("line 3: expected AT+CMGS=<length>"));
        assert!(gsm_err(&good.replace('\u{1a}', ""))
            .contains("line 4: PDU must be terminated with Ctrl-Z"));
        assert!(gsm_err(&good.replace("9199F0", "9199f0")).contains("not uppercase hex"));
        assert!(gsm_err(&good.replace("9199F0", "9199F")).contains("not uppercase hex"));
        assert!(gsm_err(&good.replace("AT+CMGS=", "AT+CMGS=1")).contains("but the TPDU has"));
        assert!(gsm_err("AT+CMGF=0\rAT+CSMS=0\r").contains("no AT+CMGS parts"));
    }

    #[test]
    fn gsm_rejects_truncated_pdus() {
        let line = |pdu: &str, n: usize| format!("AT+CMGF=0\rAT+CMGS={n}\r{pdu}\u{1a}\r");
        assert!(gsm_err(&line("FF41", 0)).contains("ends before the end of the SMSC address"));
        assert!(gsm_err(&line("00", 0)).contains("ends before the first octet (TP-MTI)"));
        assert!(gsm_err(&line("0041", 1)).contains("ends before TP-MR"));
        assert!(gsm_err(&line("00410005", 3)).contains("ends before the TP-DA type of address"));
        assert!(gsm_err(&line("004100058191", 5)).contains("ends before the end of TP-DA"));
        assert!(gsm_err(&line("00410005819199F000", 8)).contains("ends before TP-DCS"));
        assert!(gsm_err(&line("00410005819199F00000", 9)).contains("ends before TP-UDL"));
    }

    #[test]
    fn gsm_rejects_bad_tpdu_fields() {
        let text = "{}";
        let (r, sept) = (reference(text), septets(text));
        let mut ud = udh(r, 1, 1);
        ud.extend(pack_septets(&sept, 49));
        let udl = (7 + sept.len()) as u8;
        let with = |fo: u8, toa: u8, da: &str, pid: u8, dcs: u8| {
            gsm_err(&session(&[tpdu(fo, toa, da, pid, dcs, udl, &ud)]))
        };
        assert!(with(0x40, 0x81, GSM_DA, 0, 0).contains("TP-MTI is not SMS-SUBMIT"));
        assert!(with(0x51, 0x81, GSM_DA, 0, 0).contains("TP-VPF must be 0"));
        assert!(with(0x41, 0x91, GSM_DA, 0, 0).contains("type of address 0x91"));
        assert!(with(0x41, 0x81, "12345", 0, 0)
            .contains("destination 12345 is not the approved short code 19990"));
        assert!(with(0x41, 0x81, GSM_DA, 0x40, 0).contains("TP-PID must be 0x00"));
        assert!(with(0x41, 0x81, GSM_DA, 0, 0x04).contains("TP-DCS 0x04"));
        assert!(with(0x01, 0x81, GSM_DA, 0, 0).contains("TP-UDHI is not set"));
        let no_udh = tpdu(0x41, 0x81, GSM_DA, 0, 0, 2, &pack_septets(&sept, 0));
        assert!(gsm_err(&session(&[no_udh])).contains("missing 8-bit concatenation UDH"));
        assert!(gsm_err(&session(&[gsm7_tpdu(&sept, r, 1, 0)]))
            .contains("part sequence 0 outside 1..1"));
        assert!(gsm_err(&session(&[gsm7_tpdu(&sept, r, 1, 2)]))
            .contains("part sequence 2 outside 1..1"));
    }

    #[test]
    fn gsm_rejects_bad_user_data() {
        let r = reference("{}");
        let short = tpdu(0x41, 0x81, GSM_DA, 0, 0, 6, &udh(r, 1, 1));
        assert!(gsm_err(&session(&[short])).contains("UDL 6 out of range"));
        let mut ud = udh(r, 1, 1);
        ud.extend([0u8; 135]);
        let long = tpdu(0x41, 0x81, GSM_DA, 0, 0, 161, &ud);
        assert!(gsm_err(&session(&[long])).contains("UDL 161 out of range"));
        let mut cut = gsm7_tpdu(&septets("{\"k\":1}"), r, 1, 1);
        cut.pop();
        assert!(gsm_err(&session(&[cut])).contains("user data is 13 octets, UDL 16 needs 14"));
        let mut dangling = septets("{}");
        dangling.push(GSM_ESC);
        assert!(gsm_err(&session(&[gsm7_tpdu(&dangling, r, 1, 1)])).contains("escape sequence"));
        let unknown = [septets("{}"), vec![GSM_ESC, 0x01]].concat();
        assert!(gsm_err(&session(&[gsm7_tpdu(&unknown, r, 1, 1)])).contains("unknown extension"));
        let mut ud = udh(r, 1, 1);
        ud.extend([0x00, 0x7b, 0x00, 0x7d]);
        let mismatch = tpdu(0x41, 0x81, GSM_DA, 0, 0x08, 11, &ud);
        assert!(gsm_err(&session(&[mismatch])).contains("TP-UDL declares 11"));
        ud.push(0x00);
        let odd = tpdu(0x41, 0x81, GSM_DA, 0, 0x08, 11, &ud);
        assert!(gsm_err(&session(&[odd])).contains("not a whole number of 16-bit characters"));
        let lone = ucs2_tpdu(&[0x22, 0xd83d, 0x22], r, 1, 1);
        assert!(gsm_err(&session(&[lone])).contains("unpaired surrogate"));
    }

    #[test]
    fn gsm_rejects_inconsistent_concatenation() {
        let text = "{\"k\":1}";
        let r = reference(text);
        let (a, b) = (septets("{\"k\""), septets(":1}"));
        let ok = [gsm7_tpdu(&a, r, 2, 1), gsm7_tpdu(&b, r, 2, 2)];
        assert_eq!(carried(&decode_gsm_sms(&session(&ok)).unwrap()), text);
        let units: Vec<u16> = ":1}".encode_utf16().collect();
        let mixed = [gsm7_tpdu(&a, r, 2, 1), ucs2_tpdu(&units, r, 2, 2)];
        assert!(gsm_err(&session(&mixed)).contains("mixed data coding schemes"));
        let disagree = [gsm7_tpdu(&a, r, 2, 1), gsm7_tpdu(&b, r ^ 1, 2, 2)];
        assert!(gsm_err(&session(&disagree)).contains("disagree on concatenation reference"));
        let duplicate = [gsm7_tpdu(&a, r, 2, 1), gsm7_tpdu(&a, r, 2, 1)];
        assert!(gsm_err(&session(&duplicate)).contains("duplicate part sequence 1"));
        let incomplete = [gsm7_tpdu(&a, r, 2, 1)];
        assert!(gsm_err(&session(&incomplete)).contains("received 1 of 2 parts"));
        let wrong_ref = [gsm7_tpdu(&septets(text), r ^ 1, 1, 1)];
        assert!(gsm_err(&session(&wrong_ref)).contains("reference does not match payload checksum"));
        assert!(gsm_err(&one_part("{")).starts_with("SMS payload invalid: "));
    }

    // ───────────── NMT-450 (E-4511) ─────────────

    fn nmt_err(input: &str) -> String {
        let (code, msg) = decode_nmt450(input).expect_err("must be rejected");
        assert_eq!(code, "E-4511", "{msg}");
        msg
    }

    /// A call carrying arbitrary payload octets, with matching CRC and channel.
    fn nmt_call(bytes: &[u8]) -> String {
        let crc = crc16_ccitt(bytes);
        let frames: Vec<String> = bytes
            .chunks(16)
            .map(|c| c.iter().map(|b| format!("{:03}", b)).collect())
            .collect();
        format!(
            "NMT450 MTX:KOUVOLA-1 AREA:19\nCH:{}\nATDT 019990\nCONNECT 1200/NMT\nDTMF:{}#\nCRC:{:04X}\nNO CARRIER\n",
            crc % NMT_CHANNELS + 1,
            frames.join("*"),
            crc
        )
    }

    #[test]
    fn nmt_call_layout() {
        assert_eq!(nmt_call(SAMPLE.as_bytes()), encode_nmt450(&parse(SAMPLE)));
        let call = encode_nmt450(&parse("{}"));
        assert!(call.contains("\nCH:163\n") && call.contains("DTMF:123125#\nCRC:6696\n"));
        let v = decode_nmt450(&encode_nmt450(&parse(SAMPLE)).replace('\n', "\r\n")).unwrap();
        assert_eq!(carried(&v), SAMPLE);
    }

    #[test]
    fn nmt_rejects_every_malformed_line() {
        let good = encode_nmt450(&parse(SAMPLE));
        let sub = |from: &str, to: &str| {
            assert!(good.contains(from), "{from}");
            nmt_err(&good.replacen(from, to, 1))
        };
        assert!(sub("KOUVOLA", "KÖUVOLA").contains("7-bit ASCII"));
        for (from, to) in [
            ("NMT450 ", "NMT900 "),
            ("AREA:19", "AREA:123"),
            ("KOUVOLA-1", "kouvola-1"),
            ("KOUVOLA-1 ", ""),
        ] {
            assert!(sub(from, to).contains("First line must be"), "{to}");
        }
        for to in ["CH:0", "CH:181", "CH:x", "CH:", "CH:99999999999999999999"] {
            assert!(
                sub("CH:35", to).contains("Channel must be CH:1..180"),
                "{to}"
            );
        }
        assert!(sub("CH:35", "CH:36").contains("assigns channel 35, call used CH:36"));
        assert!(sub("ATDT 019990", "ATDT").contains("Missing ATDT dial line"));
        assert!(sub("ATDT 019990", "ATDT 01999O").contains("Missing ATDT dial line"));
        assert!(sub("CONNECT 1200/NMT", "CONNECT 2400").contains("modem never trained"));
        assert!(sub("DTMF:123", "DTMF:A23").contains("DTMF line must be"));
        assert!(sub("125#", "125").contains("DTMF line must be"));
        assert!(sub("DTMF:123034", "DTMF:#").contains("DTMF line must be"));
        assert!(sub("DTMF:123", "DTMF:*123").contains("1..16 octets"));
        assert!(sub("DTMF:123", "DTMF:1234").contains("1..16 octets"));
        assert!(sub("057057*044", "057057044").contains("1..16 octets"));
        assert!(sub("DTMF:123", "DTMF:256").contains("DTMF octet 256 exceeds 255"));
        assert!(sub("CRC:531A", "CRC:531a").contains("Missing CRC:<4HEX> line"));
        assert!(sub("CRC:531A", "CRC:0000").contains("declared 0000, computed 531A"));
        assert!(sub("NO CARRIER\n", "NO CARRIER\nATH\n").contains("must end with NO CARRIER"));
        assert!(sub("NO CARRIER\n", "").contains("must end with NO CARRIER"));
    }

    #[test]
    fn nmt_rejects_bad_payload_octets() {
        assert!(nmt_err(&nmt_call(b"{\"x\":\"\xff\"}")).contains("not valid UTF-8 (octet 6"));
        assert!(nmt_err(&nmt_call(b"{")).starts_with("NMT payload JSON invalid: "));
        assert_eq!(carried(&decode_nmt450(&nmt_call(b"[1]")).unwrap()), "[1]");
    }

    // ───────────── hostile input ─────────────

    #[test]
    fn decoders_never_panic_on_hostile_input() {
        type Decoder = fn(&str) -> Result<JsonValue, CodecError>;
        let samples: Vec<JsonValue> = payloads().iter().map(|p| parse(p)).collect();
        let codecs: [(&str, Vec<String>, Decoder); 3] = [
            (
                "E-4509",
                samples.iter().map(encode_x500).collect(),
                decode_x500,
            ),
            (
                "E-4510",
                samples.iter().map(|v| encode_gsm_sms(v).unwrap()).collect(),
                decode_gsm_sms,
            ),
            (
                "E-4511",
                samples.iter().map(encode_nmt450).collect(),
                decode_nmt450,
            ),
        ];
        let mut r = Rng(0x5eed_1999);
        for (code, seeds, decode) in &codecs {
            for trial in 0..2000 {
                let seed = &seeds[trial % seeds.len()];
                if let Err((c, _)) = decode(&mutate(seed, trial, &mut r)) {
                    assert_eq!(c, *code);
                }
            }
        }
    }
}

//! Esoteric SOAP 1.1 + 12 Custom Enterprise Namespaces + ebXML 2.0 + WS-Addressing + WS-Security 1.0
//! + XML-DSig (Exclusive C14N / SHA-1 / MD4 / MD2) Engine.
//!
//! Hostile XML/SOAP quirks enforced:
//! 1. **12 mandatory hardcoded namespace prefixes** declared directly on `<soapenv:Envelope>`:
//!    `wsu`, `wsse`, `wsa`, `soapenv`, `myst`, `legacy`, `gov`, `esb`, `eb`, `ds`, `buro`, `aud`
//!    — semantically equivalent prefixes or default namespaces are REJECTED!
//! 2. `<soapenv:Envelope>` attributes MUST appear in strictly **reverse-alphabetical (Z-to-A)** order!
//! 3. Mandatory XML 1.0 declaration + internal `<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>`
//!    (checked lexically with zero external entity resolution — 100% XXE-safe!).
//! 4. Mandatory enterprise header sprawl inside `<soapenv:Header>`:
//!    - WS-Addressing (`<wsa:Action>`, `<wsa:MessageID>`, `<wsa:To>`)
//!    - ebXML 2.0 (`<eb:MessageHeader eb:version="2.0" soapenv:actor="http://schemas.xmlsoap.org/soap/actor/next" soapenv:mustUnderstand="1">`)
//!    - ESB Routing Slip (`<esb:RoutingSlip>`)
//!    - Governance (`<gov:ComplianceAttestation form="88-B" approved="MAYBE"/>`)
//!    - Legacy COBOL Copybook (`<legacy:CobolCopybookVersion>01-RECORD-V4</legacy:CobolCopybookVersion>`)
//!    - Microfiche Audit (`<aud:TapeReelId>REEL-1999-A</aud:TapeReelId>`)
//!    - WS-Security 1.0 Timestamp (`.000Z`), Nonce Replay Cache, UsernameToken, and XML-DSig
//! 5. `<soapenv:Body soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" wsu:Id="Body-1">`
//!    MUST include `<buro:RedundantAck ack="ACK-ACK"/>` and `<myst:Payload encoding="JSN-99"><![CDATA[...]]></myst:Payload>`.
//! 6. Real XML-DSig (`Exc-C14N`) supporting **SHA-1**, **MD4 (RFC 1320)**, or **MD2 (RFC 1319)**
//!    (rejecting modern SHA-256!), with mandatory **16-column CRLF punch-card wrapped Base64** `<ds:SignatureValue>`.

use crate::config::{ProxyConfig, XmlDsigAlgorithm};
use crate::crypto::{
    base64_decode, base64_decode_strict_wrapped, base64_encode, base64_encode_wrapped,
    constant_time_eq, hmac_md2, hmac_md4, hmac_sha1, md2, md4, sha1,
};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

// 12 Mandatory Enterprise Namespaces (ordered Z-to-A by prefix name!)
pub const NS_WSU: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
pub const NS_WSSE: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
pub const NS_WSA: &str = "http://www.w3.org/2005/08/addressing";
pub const NS_SOAPENV: &str = "http://schemas.xmlsoap.org/soap/envelope/";
pub const NS_MYST: &str = "urn:enterprise:mystifier:v1999";
pub const NS_LEGACY: &str = "urn:corp:mainframe:cics:legacy-bridge:1989";
pub const NS_GOV: &str = "urn:enterprise:governance:compliance:sox-prequel:1999";
pub const NS_ESB: &str = "urn:enterprise:servicebus:routing:hop-chain:v0";
pub const NS_EB: &str = "http://www.oasis-open.org/committees/ebxml-msg/schema/msg-header-2_0.xsd";
pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const NS_BURO: &str = "urn:bureaucracy:department:redundancy:department";
pub const NS_AUD: &str = "urn:audit:microfiche:archival:tape9";

pub const SOAP_ENC_STYLE: &str = "http://schemas.xmlsoap.org/soap/encoding/";
pub const SOAP_ACTOR_NEXT: &str = "http://schemas.xmlsoap.org/soap/actor/next";

pub const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ALG_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
pub const ALG_HMAC_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#hmac-sha1";
pub const ALG_MD4: &str = "http://www.w3.org/2001/04/xmldsig-more#md4";
pub const ALG_HMAC_MD4: &str = "http://www.w3.org/2001/04/xmldsig-more#hmac-md4";
pub const ALG_MD2: &str = "http://www.w3.org/2001/04/xmldsig-more#md2";
pub const ALG_HMAC_MD2: &str = "http://www.w3.org/2001/04/xmldsig-more#hmac-md2";

pub const SIG_WRAP_WIDTH: usize = 16;

pub const MANDATORY_ENVELOPE_NAMESPACES: &[(&str, &str)] = &[
    ("xmlns:wsu", NS_WSU),
    ("xmlns:wsse", NS_WSSE),
    ("xmlns:wsa", NS_WSA),
    ("xmlns:soapenv", NS_SOAPENV),
    ("xmlns:myst", NS_MYST),
    ("xmlns:legacy", NS_LEGACY),
    ("xmlns:gov", NS_GOV),
    ("xmlns:esb", NS_ESB),
    ("xmlns:eb", NS_EB),
    ("xmlns:ds", NS_DS),
    ("xmlns:buro", NS_BURO),
    ("xmlns:aud", NS_AUD),
];

fn envelope_xmlns_z_to_a() -> String {
    MANDATORY_ENVELOPE_NAMESPACES
        .iter()
        .map(|(k, v)| format!("{}=\"{}\"", k, v))
        .collect::<Vec<_>>()
        .join(" ")
}

fn dsig_uris(alg: XmlDsigAlgorithm) -> (&'static str, &'static str) {
    match alg {
        XmlDsigAlgorithm::Sha1 => (ALG_SHA1, ALG_HMAC_SHA1),
        XmlDsigAlgorithm::Md4 => (ALG_MD4, ALG_HMAC_MD4),
        XmlDsigAlgorithm::Md2 => (ALG_MD2, ALG_HMAC_MD2),
    }
}

fn dsig_digest(alg: XmlDsigAlgorithm, data: &[u8]) -> Vec<u8> {
    match alg {
        XmlDsigAlgorithm::Sha1 => sha1(data).to_vec(),
        XmlDsigAlgorithm::Md4 => md4(data).to_vec(),
        XmlDsigAlgorithm::Md2 => md2(data).to_vec(),
    }
}

fn dsig_hmac(alg: XmlDsigAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    match alg {
        XmlDsigAlgorithm::Sha1 => hmac_sha1(key, data).to_vec(),
        XmlDsigAlgorithm::Md4 => hmac_md4(key, data).to_vec(),
        XmlDsigAlgorithm::Md2 => hmac_md2(key, data).to_vec(),
    }
}

#[derive(Debug, Clone)]
pub struct SoapError {
    pub fault_code: &'static str,
    pub enterprise_code: &'static str,
    pub message: String,
    pub remediation: &'static str,
}

impl SoapError {
    pub fn new(
        fault_code: &'static str,
        enterprise_code: &'static str,
        message: impl Into<String>,
        remediation: &'static str,
    ) -> Self {
        Self {
            fault_code,
            enterprise_code,
            message: message.into(),
            remediation,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedSoapRequest {
    pub target_path: String,
    pub correlation_id: String,
    pub raw_payload: String,
    pub username: String,
}

/// Thread-safe WS-Security Nonce Replay Cache.
pub struct NonceCache {
    seen: Mutex<HashMap<String, u64>>,
    ttl_secs: u64,
}

impl NonceCache {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            ttl_secs,
        }
    }

    pub fn check_and_insert(&self, nonce: &str, now_secs: u64) -> Result<(), SoapError> {
        let mut map = self.seen.lock().unwrap();
        if map.len() > 2048 {
            let cutoff = now_secs.saturating_sub(self.ttl_secs);
            map.retain(|_, &mut ts| ts >= cutoff);
        }
        if let Some(&prev_ts) = map.get(nonce) {
            if now_secs.saturating_sub(prev_ts) <= self.ttl_secs {
                return Err(SoapError::new(
                    "wsse:FailedCheck",
                    "ESB-WSSE-4009",
                    format!("WS-Security Nonce '{}' was already consumed (replay detected)", nonce),
                    "Generate a fresh cryptographically distinct Base64 nonce for every transmission.",
                ));
            }
        }
        map.insert(nonce.to_string(), now_secs);
        Ok(())
    }
}

/// Parse, verify, and extract a cursed 12-namespace SOAP 1.1 request envelope.
pub fn parse_and_verify_soap_request(
    xml: &str,
    cfg: &ProxyConfig,
    nonce_cache: &NonceCache,
) -> Result<VerifiedSoapRequest, SoapError> {
    let trimmed = xml.trim();

    // 1. Mandatory XML declaration
    if !trimmed.starts_with("<?xml version=\"1.0\"") {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-XML-1001",
            "Missing mandatory XML 1.0 prolog: <?xml version=\"1.0\" ...?>",
            "Consult Section 1.2 of the 1999 XML Integration Binder.",
        ));
    }

    // 2. Mandatory DTD ritual (lexical only — XXE-safe!)
    if cfg.enforce_dtd_ritual {
        let expected_dtd = "<!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>";
        if !trimmed.contains(expected_dtd) {
            return Err(SoapError::new(
                "soapenv:Client",
                "ESB-XML-1002",
                format!(
                    "Missing mandatory internal DTD declaration '{}'",
                    expected_dtd
                ),
                "Override your serializer to emit the literal internal DTD subset.",
            ));
        }
        if !trimmed.contains("&corp;") {
            return Err(SoapError::new(
                "soapenv:Client",
                "ESB-XML-1003",
                "Internal DTD entity &corp; was declared but never referenced inside <myst:Copyright>&corp;</myst:Copyright>",
                "Reference &corp; inside <myst:Copyright>.",
            ));
        }
    }

    // 3. Enforce all 12 custom enterprise namespaces on <soapenv:Envelope> in reverse-alphabetical order!
    let env_open = extract_opening_tag(trimmed, "soapenv:Envelope").ok_or_else(|| {
        SoapError::new(
            "soapenv:VersionMismatch",
            "ESB-SOAP-1010",
            "Root element MUST use literal prefix 'soapenv:Envelope'",
            "Hardcode namespace prefix 'soapenv'.",
        )
    })?;

    let env_attrs = parse_tag_attributes(&env_open)?;
    for &(req_k, req_v) in MANDATORY_ENVELOPE_NAMESPACES {
        match env_attrs.iter().find(|(k, _)| k == req_k) {
            Some((_, v)) if v == req_v => {}
            _ => {
                return Err(SoapError::new(
                    "soapenv:Client",
                    "ESB-NS-1011",
                    format!(
                        "<soapenv:Envelope> missing mandatory custom namespace binding {}=\"{}\" (all 12 enterprise namespaces required!)",
                        req_k, req_v
                    ),
                    "Declare all 12 mandatory enterprise namespaces directly on <soapenv:Envelope>.",
                ));
            }
        }
    }

    if cfg.enforce_reverse_attr_order {
        let attr_names: Vec<&str> = env_attrs.iter().map(|(k, _)| k.as_str()).collect();
        let mut expected_rev = attr_names.clone();
        expected_rev.sort_by(|a, b| b.cmp(a));
        if attr_names != expected_rev {
            return Err(SoapError::new(
                "soapenv:Client",
                "ESB-XML-1012",
                format!(
                    "Attributes on <soapenv:Envelope> MUST be in STRICT REVERSE-ALPHABETICAL order! Got {:?}, expected {:?}",
                    attr_names, expected_rev
                ),
                "Hand-sort all 12 xmlns:* attributes Z-to-A.",
            ));
        }
    }

    // 4. Locate SOAP Header & verify esoteric multi-namespace headers
    let header_xml = extract_element_outer(trimmed, "soapenv:Header").ok_or_else(|| {
        SoapError::new(
            "soapenv:MustUnderstand",
            "ESB-SOAP-1020",
            "Missing mandatory <soapenv:Header> block",
            "Include <soapenv:Header> with WS-Addressing, ebXML, ESB RoutingSlip, Governance, Legacy, Audit, and WS-Security.",
        )
    })?;

    verify_custom_namespace_headers(&header_xml)?;

    // 5. Locate SOAP Body with soapenv:encodingStyle + wsu:Id="Body-1" + RedundantAck
    let body_outer = extract_element_outer(trimmed, "soapenv:Body").ok_or_else(|| {
        SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1021",
            "Missing mandatory <soapenv:Body> element",
            "Include <soapenv:Body soapenv:encodingStyle=\"...\" wsu:Id=\"Body-1\">.",
        )
    })?;

    let body_open = extract_opening_tag(&body_outer, "soapenv:Body").unwrap();
    let body_attrs = parse_tag_attributes(&body_open)?;
    if !body_attrs
        .iter()
        .any(|(k, v)| k == "wsu:Id" && v == "Body-1")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1022",
            "<soapenv:Body> MUST carry literal attribute wsu:Id=\"Body-1\"",
            "Add wsu:Id=\"Body-1\" to <soapenv:Body>.",
        ));
    }
    if !body_attrs
        .iter()
        .any(|(k, v)| k == "soapenv:encodingStyle" && v == SOAP_ENC_STYLE)
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1023",
            format!(
                "<soapenv:Body> MUST declare soapenv:encodingStyle=\"{}\"",
                SOAP_ENC_STYLE
            ),
            "Declare SOAP 1.1 encodingStyle on <soapenv:Body>.",
        ));
    }
    if !body_outer.contains("<buro:RedundantAck ack=\"ACK-ACK\"/>")
        && !body_outer.contains("<buro:RedundantAck ack=\"ACK-ACK\"></buro:RedundantAck>")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1024",
            "Missing mandatory Department of Redundancy Department element <buro:RedundantAck ack=\"ACK-ACK\"/> in <soapenv:Body>",
            "Include <buro:RedundantAck ack=\"ACK-ACK\"/> inside <myst:InvokeRequest>.",
        ));
    }

    // 6. Verify WS-Security block
    let sec_outer = extract_element_outer(&header_xml, "wsse:Security").ok_or_else(|| {
        SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2001",
            "Missing <wsse:Security soapenv:mustUnderstand=\"1\"> inside <soapenv:Header>",
            "Consult OASIS WS-Security 1.0 (2004).",
        )
    })?;
    let sec_open = extract_opening_tag(&sec_outer, "wsse:Security").unwrap();
    let sec_attrs = parse_tag_attributes(&sec_open)?;
    if !sec_attrs
        .iter()
        .any(|(k, v)| k == "soapenv:mustUnderstand" && v == "1")
    {
        return Err(SoapError::new(
            "soapenv:MustUnderstand",
            "ESB-WSSE-2002",
            "<wsse:Security> MUST specify soapenv:mustUnderstand=\"1\"",
            "Set soapenv:mustUnderstand=\"1\".",
        ));
    }

    let created_str = extract_element_inner(&sec_outer, "wsu:Created").ok_or_else(|| {
        SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2003",
            "Missing <wsu:Created>",
            "Provide .000Z UTC timestamp.",
        )
    })?;
    let expires_str = extract_element_inner(&sec_outer, "wsu:Expires").ok_or_else(|| {
        SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2004",
            "Missing <wsu:Expires>",
            "Provide .000Z UTC timestamp.",
        )
    })?;

    let created_ts = parse_wsse_iso8601(created_str.trim())?;
    let expires_ts = parse_wsse_iso8601(expires_str.trim())?;
    let now_ts = current_unix_secs();

    if expires_ts <= created_ts {
        return Err(SoapError::new(
            "wsu:MessageExpired",
            "ESB-WSSE-2005",
            "<wsu:Expires> must be strictly later than <wsu:Created>",
            "Check TTL calculation.",
        ));
    }
    if now_ts > expires_ts.saturating_add(cfg.wsse_clock_skew_secs) {
        return Err(SoapError::new(
            "wsu:MessageExpired",
            "ESB-WSSE-2006",
            format!(
                "WS-Security Timestamp expired (expires={}, now={})",
                expires_ts, now_ts
            ),
            "Synchronize via NTP stratum-1 mainframe clock.",
        ));
    }
    if created_ts > now_ts.saturating_add(cfg.wsse_clock_skew_secs) {
        return Err(SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2007",
            "WS-Security <wsu:Created> is too far in the future",
            "Stop trying to time-travel past the mainframe.",
        ));
    }

    let nonce_str = extract_element_inner(&sec_outer, "wsse:Nonce").ok_or_else(|| {
        SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2008",
            "Missing <wsse:Nonce>",
            "Include unique Base64 nonce.",
        )
    })?;
    let nonce_clean = nonce_str.trim();
    if nonce_clean.len() < 8 || base64_decode(nonce_clean).is_err() {
        return Err(SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2009",
            "<wsse:Nonce> must be valid Base64 of at least 6 raw bytes",
            "Base64-encode a fresh random value.",
        ));
    }
    nonce_cache.check_and_insert(nonce_clean, now_ts)?;

    let username = extract_element_inner(&sec_outer, "wsse:Username")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SoapError::new(
                "wsse:FailedAuthentication",
                "ESB-WSSE-2010",
                "Missing <wsse:Username> in <wsse:UsernameToken>",
                "Provide an enterprise service account username.",
            )
        })?;

    // 7. Verify XML-DSig Signature (Exc-C14N + SHA-1/MD4/MD2 + 16-char CRLF wrap!)
    if cfg.enforce_xmldsig {
        verify_xmldsig(
            &sec_outer,
            &body_outer,
            &cfg.hmac_secret,
            cfg.xmldsig_algorithm,
        )?;
    }

    // 8. Extract business elements from <soapenv:Body>
    let target_path = extract_element_inner(&body_outer, "myst:TargetResource")
        .map(|s| xml_unescape(s.trim()))
        .filter(|s| s.starts_with('/'))
        .ok_or_else(|| {
            SoapError::new(
                "soapenv:Client",
                "ESB-BIZ-3001",
                "Missing or invalid <myst:TargetResource> (must start with '/')",
                "Specify real upstream path inside <myst:TargetResource>.",
            )
        })?;

    let correlation_id = extract_element_inner(&body_outer, "myst:CorrelationId")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SoapError::new(
                "soapenv:Client",
                "ESB-BIZ-3002",
                "Missing <myst:CorrelationId>",
                "Supply a correlation ID.",
            )
        })?;

    let payload_outer = extract_element_outer(&body_outer, "myst:Payload").ok_or_else(|| {
        SoapError::new(
            "soapenv:Client",
            "ESB-BIZ-3003",
            "Missing <myst:Payload encoding=\"JSN-99\">",
            "Wrap JSN-99 inside CDATA.",
        )
    })?;
    let payload_open = extract_opening_tag(&payload_outer, "myst:Payload").unwrap();
    let payload_attrs = parse_tag_attributes(&payload_open)?;
    if cfg.enforce_broken_json
        && !payload_attrs
            .iter()
            .any(|(k, v)| k == "encoding" && v == "JSN-99")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-BIZ-3004",
            "<myst:Payload> MUST carry attribute encoding=\"JSN-99\"",
            "Declare encoding=\"JSN-99\".",
        ));
    }

    let payload_inner = extract_element_inner(&body_outer, "myst:Payload").unwrap_or_default();
    let trimmed_inner = payload_inner.trim();
    let raw_payload = if let Some(rest) = trimmed_inner.strip_prefix("<![CDATA[") {
        rest.strip_suffix("]]>")
            .ok_or_else(|| {
                SoapError::new(
                    "soapenv:Client",
                    "ESB-XML-3005",
                    "Unterminated <![CDATA[",
                    "Close with ]]>.",
                )
            })?
            .to_string()
    } else {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-XML-3006",
            "Raw non-CDATA content in <myst:Payload> is FORBIDDEN!",
            "Wrap JSN-99 inside <![CDATA[...]]>.",
        ));
    };

    Ok(VerifiedSoapRequest {
        target_path,
        correlation_id,
        raw_payload,
        username,
    })
}

fn verify_custom_namespace_headers(header_xml: &str) -> Result<(), SoapError> {
    // WS-Addressing
    if extract_element_inner(header_xml, "wsa:Action")
        .as_deref()
        .map(str::trim)
        != Some("urn:enterprise:mystifier:v1999#Invoke")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1030",
            "Missing or mismatched <wsa:Action>urn:enterprise:mystifier:v1999#Invoke</wsa:Action>",
            "Include WS-Addressing <wsa:Action>, <wsa:MessageID>, and <wsa:To>.",
        ));
    }
    if extract_element_inner(header_xml, "wsa:MessageID")
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1031",
            "Missing mandatory WS-Addressing <wsa:MessageID> inside <soapenv:Header>",
            "Provide <wsa:MessageID>urn:uuid:...</wsa:MessageID>.",
        ));
    }

    // ebXML 2.0 MessageHeader
    let eb_open = extract_opening_tag(header_xml, "eb:MessageHeader").ok_or_else(|| {
        SoapError::new(
            "soapenv:MustUnderstand",
            "ESB-SOAP-1032",
            "Missing mandatory ebXML 2.0 <eb:MessageHeader eb:version=\"2.0\" soapenv:actor=\"http://schemas.xmlsoap.org/soap/actor/next\" soapenv:mustUnderstand=\"1\">",
            "Include ebXML 2.0 MessageHeader.",
        )
    })?;
    let eb_attrs = parse_tag_attributes(&eb_open)?;
    if !eb_attrs
        .iter()
        .any(|(k, v)| k == "eb:version" && v == "2.0")
        || !eb_attrs
            .iter()
            .any(|(k, v)| k == "soapenv:actor" && v == SOAP_ACTOR_NEXT)
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1033",
            "<eb:MessageHeader> MUST declare eb:version=\"2.0\" and soapenv:actor=\"http://schemas.xmlsoap.org/soap/actor/next\"",
            "Check ebXML 2.0 MessageHeader attributes.",
        ));
    }
    if extract_element_inner(header_xml, "eb:CPAId")
        .as_deref()
        .map(str::trim)
        != Some("CPA-1999")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1034",
            "Missing <eb:CPAId>CPA-1999</eb:CPAId> inside <eb:MessageHeader>",
            "Include CPA-1999 agreement ID.",
        ));
    }

    // ESB RoutingSlip
    let slip = extract_element_inner(header_xml, "esb:RoutingSlip").ok_or_else(|| {
        SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1035",
            "Missing <esb:RoutingSlip> with INGRESS-ZOS -> MYSTIFIER-CORE hops",
            "Include <esb:RoutingSlip>.",
        )
    })?;
    if !slip.contains("INGRESS-ZOS") || !slip.contains("MYSTIFIER-CORE") {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1036",
            "<esb:RoutingSlip> must traverse both INGRESS-ZOS and MYSTIFIER-CORE hops",
            "Declare both ESB hops.",
        ));
    }

    // Governance ComplianceAttestation
    let gov_open =
        extract_opening_tag(header_xml, "gov:ComplianceAttestation").ok_or_else(|| {
            SoapError::new(
                "soapenv:Client",
                "ESB-SOAP-1037",
                "Missing <gov:ComplianceAttestation form=\"88-B\" approved=\"MAYBE\"/>",
                "Attach SOX-Prequel Form 88-B governance attestation.",
            )
        })?;
    let gov_attrs = parse_tag_attributes(&gov_open)?;
    if !gov_attrs.iter().any(|(k, v)| k == "form" && v == "88-B")
        || !gov_attrs
            .iter()
            .any(|(k, v)| k == "approved" && v == "MAYBE")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1038",
            "<gov:ComplianceAttestation> MUST have form=\"88-B\" and approved=\"MAYBE\"",
            "Do not claim approved=\"YES\"; enterprise governance is perpetually MAYBE.",
        ));
    }

    // Legacy COBOL Copybook & Audit Microfiche Tape Reel
    if extract_element_inner(header_xml, "legacy:CobolCopybookVersion")
        .as_deref()
        .map(str::trim)
        != Some("01-RECORD-V4")
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1039",
            "Missing <legacy:CobolCopybookVersion>01-RECORD-V4</legacy:CobolCopybookVersion>",
            "Declare COBOL copybook version 01-RECORD-V4.",
        ));
    }
    if extract_element_inner(header_xml, "aud:TapeReelId")
        .map(|s| !s.trim().starts_with("REEL-"))
        .unwrap_or(true)
    {
        return Err(SoapError::new(
            "soapenv:Client",
            "ESB-SOAP-1040",
            "Missing <aud:TapeReelId>REEL-...</aud:TapeReelId> microfiche archival tag",
            "Supply an archival reel ID starting with 'REEL-'.",
        ));
    }

    Ok(())
}

fn verify_xmldsig(
    sec_outer: &str,
    body_outer: &str,
    hmac_secret: &str,
    alg: XmlDsigAlgorithm,
) -> Result<(), SoapError> {
    let sig_outer = extract_element_outer(sec_outer, "ds:Signature").ok_or_else(|| {
        SoapError::new(
            "wsse:FailedCheck",
            "ESB-DSIG-5001",
            "Missing mandatory <ds:Signature> element inside <wsse:Security>",
            "Sign <soapenv:Body wsu:Id=\"Body-1\"> using XML-DSig.",
        )
    })?;

    let signed_info_outer =
        extract_element_outer(&sig_outer, "ds:SignedInfo").ok_or_else(|| {
            SoapError::new(
                "wsse:FailedCheck",
                "ESB-DSIG-5002",
                "Missing <ds:SignedInfo> inside <ds:Signature>",
                "Include <ds:SignedInfo> per W3C XML-DSig 1.0.",
            )
        })?;

    if !signed_info_outer.contains(ALG_EXC_C14N) {
        return Err(SoapError::new(
            "wsse:UnsupportedAlgorithm",
            "ESB-DSIG-5003",
            format!("CanonicalizationMethod MUST be '{}'", ALG_EXC_C14N),
            "Use Exclusive XML Canonicalization 1.0.",
        ));
    }
    if signed_info_outer.contains("sha256") || signed_info_outer.contains("hmac-sha256") {
        return Err(SoapError::new(
            "wsse:UnsupportedAlgorithm",
            "ESB-DSIG-5004",
            "SHA-256 is too modern for our 1999 mainframe HSM! Downgrade to SHA-1, MD4, or MD2.",
            "Configure your XML-DSig library to use antique digest algorithms.",
        ));
    }

    let (expected_digest_uri, expected_sig_uri) = dsig_uris(alg);
    if !signed_info_outer.contains(expected_sig_uri)
        || !signed_info_outer.contains(expected_digest_uri)
    {
        return Err(SoapError::new(
            "wsse:UnsupportedAlgorithm",
            "ESB-DSIG-5005",
            format!(
                "XML-DSig MUST use SignatureMethod '{}' and DigestMethod '{}'",
                expected_sig_uri, expected_digest_uri
            ),
            "Match the configured antique XML-DSig algorithm (SHA-1, MD4, or MD2).",
        ));
    }
    if !signed_info_outer.contains("URI=\"#Body-1\"") {
        return Err(SoapError::new(
            "wsse:FailedCheck",
            "ESB-DSIG-5006",
            "<ds:Reference> MUST target URI=\"#Body-1\"",
            "Reference Body via URI=\"#Body-1\".",
        ));
    }

    // 1. Canonicalize <soapenv:Body> and verify DigestValue
    let claimed_digest_b64 = extract_element_inner(&signed_info_outer, "ds:DigestValue")
        .ok_or_else(|| {
            SoapError::new(
                "wsse:FailedCheck",
                "ESB-DSIG-5007",
                "Missing <ds:DigestValue>",
                "Compute Exc-C14N digest.",
            )
        })?;
    let claimed_digest = base64_decode(claimed_digest_b64.trim()).map_err(|e| {
        SoapError::new(
            "wsse:FailedCheck",
            "ESB-DSIG-5008",
            format!("Invalid Base64 in <ds:DigestValue>: {}", e),
            "Provide valid Base64 digest.",
        )
    })?;

    let c14n_body = exclusive_c14n(body_outer);
    let actual_digest = dsig_digest(alg, c14n_body.as_bytes());
    if !constant_time_eq(&claimed_digest, &actual_digest) {
        return Err(SoapError::new(
            "wsse:FailedCheck",
            "ESB-DSIG-5009",
            format!(
                "XML-DSig DigestValue mismatch for #Body-1 ({})! Expected '{}', got '{}'",
                alg,
                base64_encode(&actual_digest),
                claimed_digest_b64.trim()
            ),
            "Ensure you canonicalize <soapenv:Body> with xml-exc-c14n# before hashing.",
        ));
    }

    // 2. Canonicalize <ds:SignedInfo> and verify HMAC SignatureValue (16-char CRLF wrap!)
    let sig_val_str = extract_element_inner(&sig_outer, "ds:SignatureValue").ok_or_else(|| {
        SoapError::new(
            "wsse:FailedCheck",
            "ESB-DSIG-5010",
            "Missing <ds:SignatureValue>",
            "Compute HMAC over SignedInfo.",
        )
    })?;
    let claimed_sig =
        base64_decode_strict_wrapped(sig_val_str.trim(), SIG_WRAP_WIDTH).map_err(|e| {
            SoapError::new(
                "wsse:FailedCheck",
                "ESB-DSIG-5011",
                format!(
                    "SignatureValue rejected: {} (MUST be Base64 wrapped at {} chars with CRLF!)",
                    e, SIG_WRAP_WIDTH
                ),
                "Wrap Base64 SignatureValue every 16 characters using \\r\\n.",
            )
        })?;

    let c14n_signed_info = exclusive_c14n(&signed_info_outer);
    let expected_sig = dsig_hmac(alg, hmac_secret.as_bytes(), c14n_signed_info.as_bytes());
    if !constant_time_eq(&claimed_sig, &expected_sig) {
        return Err(SoapError::new(
            "wsse:FailedAuthentication",
            "ESB-DSIG-5012",
            format!("XML-DSig {} SignatureValue verification FAILED!", alg),
            "Verify HMAC shared secret and Exc-C14N of <ds:SignedInfo>.",
        ));
    }

    Ok(())
}

/// Build a fully compliant, 12-namespace, cryptographically signed SOAP 1.1 request envelope.
pub fn build_signed_soap_request(
    target_path: &str,
    correlation_id: &str,
    username: &str,
    nonce_b64: &str,
    jsn99_payload: &str,
    hmac_secret: &str,
    now_secs: u64,
) -> String {
    build_signed_soap_request_with_alg(
        target_path,
        correlation_id,
        username,
        nonce_b64,
        jsn99_payload,
        hmac_secret,
        now_secs,
        XmlDsigAlgorithm::Sha1,
    )
}

/// Build a signed 12-namespace SOAP 1.1 request envelope using the specified XML-DSig algorithm (SHA-1, MD4, or MD2).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_soap_request_with_alg(
    target_path: &str,
    correlation_id: &str,
    username: &str,
    nonce_b64: &str,
    jsn99_payload: &str,
    hmac_secret: &str,
    now_secs: u64,
    alg: XmlDsigAlgorithm,
) -> String {
    let created = format_wsse_iso8601(now_secs);
    let expires = format_wsse_iso8601(now_secs + 45);

    let body_outer = format!(
        "<soapenv:Body soapenv:encodingStyle=\"{enc}\" wsu:Id=\"Body-1\">\
<myst:InvokeRequest>\
<myst:Copyright>&corp;</myst:Copyright>\
<myst:CorrelationId>{corr}</myst:CorrelationId>\
<myst:TargetResource>{path}</myst:TargetResource>\
<buro:RedundantAck ack=\"ACK-ACK\"/>\
<myst:Payload encoding=\"JSN-99\"><![CDATA[{payload}]]></myst:Payload>\
</myst:InvokeRequest>\
</soapenv:Body>",
        enc = SOAP_ENC_STYLE,
        corr = xml_escape(correlation_id),
        path = xml_escape(target_path),
        payload = jsn99_payload
    );

    let digest_b64 = base64_encode(&dsig_digest(alg, exclusive_c14n(&body_outer).as_bytes()));
    let signed_info = build_signed_info_xml(&digest_b64, alg);
    let sig_bytes = dsig_hmac(
        alg,
        hmac_secret.as_bytes(),
        exclusive_c14n(&signed_info).as_bytes(),
    );
    let sig_b64 = base64_encode_wrapped(&sig_bytes, SIG_WRAP_WIDTH);

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>\n\
<soapenv:Envelope {xmlns}>\n\
  <soapenv:Header>\n\
    <wsa:Action>urn:enterprise:mystifier:v1999#Invoke</wsa:Action>\n\
    <wsa:MessageID>urn:uuid:{corr}</wsa:MessageID>\n\
    <wsa:To>urn:enterprise:esb:mainframe-gateway</wsa:To>\n\
    <wsa:ReplyTo><wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address></wsa:ReplyTo>\n\
    <eb:MessageHeader eb:version=\"2.0\" soapenv:actor=\"{actor}\" soapenv:mustUnderstand=\"1\">\n\
      <eb:From><eb:PartyId>PENITENT-CLIENT</eb:PartyId></eb:From>\n\
      <eb:To><eb:PartyId>MAINFRAME-ZOS</eb:PartyId></eb:To>\n\
      <eb:CPAId>CPA-1999</eb:CPAId>\n\
      <eb:ConversationId>{corr}</eb:ConversationId>\n\
    </eb:MessageHeader>\n\
    <esb:RoutingSlip>\n\
      <esb:Hop seq=\"1\">INGRESS-ZOS</esb:Hop>\n\
      <esb:Hop seq=\"2\">MYSTIFIER-CORE</esb:Hop>\n\
    </esb:RoutingSlip>\n\
    <gov:ComplianceAttestation form=\"88-B\" approved=\"MAYBE\"/>\n\
    <legacy:CobolCopybookVersion>01-RECORD-V4</legacy:CobolCopybookVersion>\n\
    <aud:TapeReelId>REEL-1999-A</aud:TapeReelId>\n\
    <wsse:Security soapenv:mustUnderstand=\"1\">\n\
      <wsu:Timestamp wsu:Id=\"TS-1\">\n\
        <wsu:Created>{created}</wsu:Created>\n\
        <wsu:Expires>{expires}</wsu:Expires>\n\
      </wsu:Timestamp>\n\
      <wsse:UsernameToken>\n\
        <wsse:Username>{user}</wsse:Username>\n\
        <wsse:Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">{nonce}</wsse:Nonce>\n\
      </wsse:UsernameToken>\n\
      <ds:Signature>\n\
        {signed_info}\n\
        <ds:SignatureValue>{sig}</ds:SignatureValue>\n\
      </ds:Signature>\n\
    </wsse:Security>\n\
  </soapenv:Header>\n\
  {body}\n\
</soapenv:Envelope>",
        xmlns = envelope_xmlns_z_to_a(),
        corr = xml_escape(correlation_id),
        actor = SOAP_ACTOR_NEXT,
        created = created,
        expires = expires,
        user = xml_escape(username),
        nonce = nonce_b64,
        signed_info = signed_info,
        sig = sig_b64,
        body = body_outer,
    )
}

/// Build a signed 12-namespace SOAP 1.1 response envelope.
pub fn build_signed_soap_response(
    correlation_id: &str,
    upstream_status: u16,
    jsn99_payload: &str,
    hmac_secret: &str,
) -> String {
    build_signed_soap_response_with_alg(
        correlation_id,
        upstream_status,
        jsn99_payload,
        hmac_secret,
        XmlDsigAlgorithm::Sha1,
    )
}

pub fn build_signed_soap_response_with_alg(
    correlation_id: &str,
    upstream_status: u16,
    jsn99_payload: &str,
    hmac_secret: &str,
    alg: XmlDsigAlgorithm,
) -> String {
    let now_secs = current_unix_secs();
    let created = format_wsse_iso8601(now_secs);
    let expires = format_wsse_iso8601(now_secs + 60);

    let body_outer = format!(
        "<soapenv:Body soapenv:encodingStyle=\"{enc}\" wsu:Id=\"Body-1\">\
<myst:InvokeResponse>\
<myst:Copyright>&corp;</myst:Copyright>\
<myst:CorrelationId>{corr}</myst:CorrelationId>\
<myst:UpstreamHttpStatus>{status}</myst:UpstreamHttpStatus>\
<buro:RedundantAck ack=\"ACK-ACK\"/>\
<myst:Payload encoding=\"JSN-99\"><![CDATA[{payload}]]></myst:Payload>\
</myst:InvokeResponse>\
</soapenv:Body>",
        enc = SOAP_ENC_STYLE,
        corr = xml_escape(correlation_id),
        status = upstream_status,
        payload = jsn99_payload
    );

    let digest_b64 = base64_encode(&dsig_digest(alg, exclusive_c14n(&body_outer).as_bytes()));
    let signed_info = build_signed_info_xml(&digest_b64, alg);
    let sig_bytes = dsig_hmac(
        alg,
        hmac_secret.as_bytes(),
        exclusive_c14n(&signed_info).as_bytes(),
    );
    let sig_b64 = base64_encode_wrapped(&sig_bytes, SIG_WRAP_WIDTH);

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>\n\
<soapenv:Envelope {xmlns}>\n\
  <soapenv:Header>\n\
    <wsa:Action>urn:enterprise:mystifier:v1999#InvokeResponse</wsa:Action>\n\
    <gov:ComplianceAttestation form=\"88-B\" approved=\"MAYBE\"/>\n\
    <aud:TapeReelId>REEL-1999-OUT</aud:TapeReelId>\n\
    <wsse:Security soapenv:mustUnderstand=\"1\">\n\
      <wsu:Timestamp wsu:Id=\"TS-1\">\n\
        <wsu:Created>{created}</wsu:Created>\n\
        <wsu:Expires>{expires}</wsu:Expires>\n\
      </wsu:Timestamp>\n\
      <ds:Signature>\n\
        {signed_info}\n\
        <ds:SignatureValue>{sig}</ds:SignatureValue>\n\
      </ds:Signature>\n\
    </wsse:Security>\n\
  </soapenv:Header>\n\
  {body}\n\
</soapenv:Envelope>",
        xmlns = envelope_xmlns_z_to_a(),
        created = created,
        expires = expires,
        signed_info = signed_info,
        sig = sig_b64,
        body = body_outer,
    )
}

/// Build an authentically horrifying SOAP 1.1 Fault (always served with HTTP/1.0 200 OK!).
pub fn build_soap_fault(
    fault_code: &str,
    enterprise_code: &str,
    message: &str,
    remediation: &str,
    extra_hidden_comment: Option<&str>,
) -> String {
    let comment = match extra_hidden_comment {
        Some(c) => format!("  <!-- {} -->\n", c),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>\n\
<soapenv:Envelope {xmlns}>\n\
{comment}\
  <soapenv:Body>\n\
    <soapenv:Fault>\n\
      <faultcode>{fc}</faultcode>\n\
      <faultstring>{msg}</faultstring>\n\
      <faultactor>urn:enterprise:esb:mainframe-gateway:node-03</faultactor>\n\
      <detail>\n\
        <myst:EnterpriseFaultDetail>\n\
          <myst:EnterpriseErrorCode>{ec}</myst:EnterpriseErrorCode>\n\
          <myst:RemediationHint>{rem}</myst:RemediationHint>\n\
          <myst:Copyright>&corp;</myst:Copyright>\n\
          <myst:LegacyStackTrace>\n\
            com.corp.esb.soap.AbstractSingletonProxyFactoryBeanImpl.doMystify(Unknown Source)\n\
            com.corp.esb.cobol.EbcdicCicsBridgeManager.invokeTransaction(EbcdicCicsBridgeManager.java:1999)\n\
            org.apache.axis.handlers.SimpleAuthorizationHandler.invoke(SimpleAuthorizationHandler.java:104)\n\
          </myst:LegacyStackTrace>\n\
        </myst:EnterpriseFaultDetail>\n\
      </detail>\n\
    </soapenv:Fault>\n\
  </soapenv:Body>\n\
</soapenv:Envelope>",
        xmlns = envelope_xmlns_z_to_a(),
        comment = comment,
        fc = xml_escape(fault_code),
        msg = xml_escape(message),
        ec = xml_escape(enterprise_code),
        rem = xml_escape(remediation),
    )
}

/// Generate a gloriously bloated legacy WSDL 1.1 document describing the proxy contract.
pub fn generate_legacy_wsdl(gateway_path: &str, listen_host: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- Enterprise Service Bus Auto-Generated WSDL 1.1 (DO NOT EDIT - REGENERATED BY AXIS 1.1beta) -->
<wsdl:definitions name="ApiMystifierLegacyGateway"
    targetNamespace="urn:enterprise:mystifier:v1999"
    xmlns:tns="urn:enterprise:mystifier:v1999"
    xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema"
    xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">
  <wsdl:documentation>
    API Mystifier Enterprise Gateway (Rev 1999.4-FINAL-FINAL2).
    NOTICE: Requires 12 reverse-alphabetically ordered XML namespaces, ebXML 2.0, WS-Addressing,
    WS-Security 1.0, MD2/MD4/MD5 integrity digests, chunked CICS encoding, 9x9 Sudoku proof, and JSN-99.
  </wsdl:documentation>
  <wsdl:types>
    <xsd:schema targetNamespace="urn:enterprise:mystifier:v1999">
      <xsd:element name="InvokeRequest">
        <xsd:complexType>
          <xsd:sequence>
            <xsd:element name="Copyright" type="xsd:string"/>
            <xsd:element name="CorrelationId" type="xsd:string"/>
            <xsd:element name="TargetResource" type="xsd:string"/>
            <xsd:element name="Payload" type="xsd:string"/>
          </xsd:sequence>
        </xsd:complexType>
      </xsd:element>
      <xsd:element name="InvokeResponse">
        <xsd:complexType>
          <xsd:sequence>
            <xsd:element name="Copyright" type="xsd:string"/>
            <xsd:element name="CorrelationId" type="xsd:string"/>
            <xsd:element name="UpstreamHttpStatus" type="xsd:int"/>
            <xsd:element name="Payload" type="xsd:string"/>
          </xsd:sequence>
        </xsd:complexType>
      </xsd:element>
    </xsd:schema>
  </wsdl:types>
  <wsdl:message name="InvokeSoapIn"><wsdl:part name="parameters" element="tns:InvokeRequest"/></wsdl:message>
  <wsdl:message name="InvokeSoapOut"><wsdl:part name="parameters" element="tns:InvokeResponse"/></wsdl:message>
  <wsdl:portType name="MystifierGatewaySoapPortType">
    <wsdl:operation name="Invoke">
      <wsdl:input message="tns:InvokeSoapIn"/>
      <wsdl:output message="tns:InvokeSoapOut"/>
    </wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="MystifierGatewaySoapBinding" type="tns:MystifierGatewaySoapPortType">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="Invoke">
      <soap:operation soapAction="urn:enterprise:mystifier:v1999#Invoke"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input>
      <wsdl:output><soap:body use="literal"/></wsdl:output>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="MystifierGatewayService">
    <wsdl:port name="MystifierGatewaySoapPort" binding="tns:MystifierGatewaySoapBinding">
      <soap:address location="http://{host}{path}"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>
"#,
        host = listen_host,
        path = gateway_path
    )
}

fn build_signed_info_xml(digest_b64: &str, alg: XmlDsigAlgorithm) -> String {
    let (digest_uri, sig_uri) = dsig_uris(alg);
    format!(
        "<ds:SignedInfo>\
<ds:CanonicalizationMethod Algorithm=\"{c14n}\"/>\
<ds:SignatureMethod Algorithm=\"{sig}\"/>\
<ds:Reference URI=\"#Body-1\">\
<ds:Transforms><ds:Transform Algorithm=\"{c14n}\"/></ds:Transforms>\
<ds:DigestMethod Algorithm=\"{dig}\"/>\
<ds:DigestValue>{digest}</ds:DigestValue>\
</ds:Reference>\
</ds:SignedInfo>",
        c14n = ALG_EXC_C14N,
        sig = sig_uri,
        dig = digest_uri,
        digest = digest_b64
    )
}

// ============================================================================
// Exclusive Canonical XML (xml-exc-c14n#) — Subset Implementation
// ============================================================================

pub fn exclusive_c14n(xml: &str) -> String {
    let norm = xml.replace("\r\n", "\n").replace('\r', "\n");
    let bytes = norm.as_bytes();
    let mut out = String::with_capacity(norm.len());
    let mut i = 0;

    while i < bytes.len() {
        if norm[i..].starts_with("<!--") {
            if let Some(end) = norm[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
        }
        if norm[i..].starts_with("<![CDATA[") {
            if let Some(end) = norm[i + 9..].find("]]>") {
                let cdata = &norm[i + 9..i + 9 + end];
                out.push_str(&xml_escape(cdata));
                i = i + 9 + end + 3;
                continue;
            }
        }
        if bytes[i] == b'<' {
            if let Some(rel_gt) = find_tag_end(&norm[i..]) {
                let tag = &norm[i..=i + rel_gt];
                if tag.starts_with("</") {
                    let name = tag[2..tag.len() - 1].trim();
                    out.push_str("</");
                    out.push_str(name);
                    out.push('>');
                } else if tag.starts_with("<?") || tag.starts_with("<!") {
                    out.push_str(tag);
                } else {
                    let self_closing = tag.ends_with("/>");
                    let inner = if self_closing {
                        &tag[1..tag.len() - 2]
                    } else {
                        &tag[1..tag.len() - 1]
                    };
                    let mut parts = inner.splitn(2, |c: char| c.is_ascii_whitespace());
                    let name = parts.next().unwrap_or("").trim();
                    let attr_str = parts.next().unwrap_or("");
                    let mut attrs = parse_tag_attributes_raw(attr_str);
                    attrs.sort_by(|(ka, _), (kb, _)| {
                        let a_ns = ka == "xmlns" || ka.starts_with("xmlns:");
                        let b_ns = kb == "xmlns" || kb.starts_with("xmlns:");
                        b_ns.cmp(&a_ns).then_with(|| ka.cmp(kb))
                    });
                    out.push('<');
                    out.push_str(name);
                    for (k, v) in attrs {
                        out.push(' ');
                        out.push_str(&k);
                        out.push_str("=\"");
                        out.push_str(&xml_escape(&v));
                        out.push('"');
                    }
                    out.push('>');
                    if self_closing {
                        out.push_str("</");
                        out.push_str(name);
                        out.push('>');
                    }
                }
                i += rel_gt + 1;
                continue;
            }
        }
        let ch = norm[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut in_quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        match in_quote {
            Some(q) if b == q => in_quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => in_quote = Some(b),
            None if b == b'>' => return Some(idx),
            _ => {}
        }
    }
    None
}

pub fn extract_opening_tag(xml: &str, tag: &str) -> Option<String> {
    let pat = format!("<{}", tag);
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find(&pat) {
        let start = search_from + rel;
        let after = start + pat.len();
        let next_b = xml.as_bytes().get(after).copied();
        if matches!(
            next_b,
            Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'>') | Some(b'/')
        ) {
            let end = find_tag_end(&xml[start..])?;
            return Some(xml[start..=start + end].to_string());
        }
        search_from = after;
    }
    None
}

pub fn extract_element_outer(xml: &str, tag: &str) -> Option<String> {
    let open_pat = format!("<{}", tag);
    let close_pat = format!("</{}>", tag);
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find(&open_pat) {
        let start = search_from + rel;
        let after = start + open_pat.len();
        let next_b = xml.as_bytes().get(after).copied();
        if matches!(
            next_b,
            Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'>') | Some(b'/')
        ) {
            let open_end = find_tag_end(&xml[start..])?;
            if xml[start..=start + open_end].ends_with("/>") {
                return Some(xml[start..=start + open_end].to_string());
            }
            let close_rel = find_outside_cdata(&xml[start + open_end + 1..], &close_pat)?;
            let end = start + open_end + 1 + close_rel + close_pat.len();
            return Some(xml[start..end].to_string());
        }
        search_from = after;
    }
    None
}

pub fn extract_element_inner(xml: &str, tag: &str) -> Option<String> {
    let outer = extract_element_outer(xml, tag)?;
    let open_end = find_tag_end(&outer)?;
    if outer[..=open_end].ends_with("/>") {
        return Some(String::new());
    }
    let close_pat = format!("</{}>", tag);
    let body = outer.strip_suffix(&close_pat)?;
    Some(body[open_end + 1..].to_string())
}

fn find_outside_cdata(haystack: &str, needle: &str) -> Option<usize> {
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with("<![CDATA[") {
            if let Some(end) = haystack[i + 9..].find("]]>") {
                i = i + 9 + end + 3;
                continue;
            }
        }
        if haystack[i..].starts_with(needle) {
            return Some(i);
        }
        let ch = haystack[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

fn parse_tag_attributes(open_tag: &str) -> Result<Vec<(String, String)>, SoapError> {
    let inner = open_tag
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim_end_matches('/');
    let mut parts = inner.splitn(2, |c: char| c.is_ascii_whitespace());
    let _name = parts.next();
    let rest = parts.next().unwrap_or("");
    Ok(parse_tag_attributes_raw(rest))
}

fn parse_tag_attributes_raw(s: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = s[k_start..i].to_string();
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'=') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            break;
        }
        i += 1;
        let v_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = xml_unescape(&s[v_start..i]);
        if i < bytes.len() {
            i += 1;
        }
        attrs.push((key, val));
    }
    attrs
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

// ============================================================================
// Pure-Rust UTC Date/Time Helpers (Civil <-> Unix Epoch)
// ============================================================================

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unix_to_utc_parts(secs: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as u32;
    let min = ((rem % 3600) / 60) as u32;
    let sec = (rem % 60) as u32;
    let weekday = ((days + 4).rem_euclid(7)) as u32;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32, hour, min, sec, weekday)
}

pub fn utc_parts_to_unix(y: i64, m: u32, d: u32, h: u32, min: u32, s: u32) -> Option<u64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || s > 59 {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + (h as u64) * 3600 + (min as u64) * 60 + (s as u64))
}

pub fn format_wsse_iso8601(secs: u64) -> String {
    let (y, m, d, h, min, s, _) = unix_to_utc_parts(secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        y, m, d, h, min, s
    )
}

pub fn parse_wsse_iso8601(s: &str) -> Result<u64, SoapError> {
    let bytes = s.as_bytes();
    if bytes.len() != 24
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || &s[19..24] != ".000Z"
    {
        return Err(SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2015",
            format!("Timestamp '{}' violates strict YYYY-MM-DDTHH:MM:SS.000Z", s),
            "Format timestamps with literal '.000Z' suffix.",
        ));
    }
    let y = s[0..4].parse::<i64>().ok();
    let m = s[5..7].parse::<u32>().ok();
    let d = s[8..10].parse::<u32>().ok();
    let h = s[11..13].parse::<u32>().ok();
    let min = s[14..16].parse::<u32>().ok();
    let sec = s[17..19].parse::<u32>().ok();
    match (y, m, d, h, min, sec) {
        (Some(y), Some(m), Some(d), Some(h), Some(min), Some(sec)) => {
            utc_parts_to_unix(y, m, d, h, min, sec).ok_or_else(|| {
                SoapError::new(
                    "wsse:InvalidSecurity",
                    "ESB-WSSE-2016",
                    "Out-of-range calendar date",
                    "Use valid UTC date.",
                )
            })
        }
        _ => Err(SoapError::new(
            "wsse:InvalidSecurity",
            "ESB-WSSE-2017",
            "Non-numeric digits in Timestamp",
            "Use ASCII digits.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twelve_namespace_soap_sign_verify_sha1_md4_md2() {
        for (idx, alg) in [
            XmlDsigAlgorithm::Sha1,
            XmlDsigAlgorithm::Md4,
            XmlDsigAlgorithm::Md2,
        ]
        .iter()
        .enumerate()
        {
            let mut cfg = ProxyConfig::default();
            cfg.xmldsig_algorithm = *alg;
            let cache = NonceCache::new(300);
            let now = current_unix_secs();
            let jsn = "/* SCHEMA-REV: 1999.4 */ {'ok' => TRUE_FLAG,};";
            let xml = build_signed_soap_request_with_alg(
                "/api/v1/orders",
                "CORR-001",
                "MAINFRAME_SVC",
                &base64_encode(format!("unique-nonce-{}", idx).as_bytes()),
                jsn,
                &cfg.hmac_secret,
                now,
                *alg,
            );
            let verified = parse_and_verify_soap_request(&xml, &cfg, &cache).unwrap();
            assert_eq!(verified.target_path, "/api/v1/orders");
            assert_eq!(verified.raw_payload, jsn);
        }
    }
}

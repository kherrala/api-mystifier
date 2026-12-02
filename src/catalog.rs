//! Complete Enterprise Error & Warning Code Catalog + Separate Trace-ID Diagnostic Oracle Store.
//!
//! When anything fails on the proxy, the primary response intentionally omits the actual error code
//! and explanation—returning only an opaque `TraceId` (`TRC-1999-...`).
//!
//! Developers must issue a separate diagnostic lookup request to `/cgi-bin/TraceOracle.asmx?op=LookupTrace`
//! (using `POST`, since it is a trivial read!) with their `TraceId` to retrieve the error code,
//! accumulated warnings, and a slightly confusing bureaucratic explanation from this catalog.
//! Traces are automatically "archived to magnetic tape" after `max_lookups` retrievals!

use crate::crypto::{hex_encode_upper, sha1};
use crate::soap_xmldsig::{current_unix_secs, format_wsse_iso8601, xml_escape};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Copy)]
pub struct CatalogEntry {
    pub code: &'static str,
    pub severity: DiagnosticSeverity,
    pub subsystem: &'static str,
    pub bureaucratic_title: &'static str,
    pub confusing_explanation: &'static str,
    pub dubious_remediation: &'static str,
}

/// Complete catalog of all possible API Mystifier error (`E-*`) and warning (`W-*`) codes.
pub const DIAGNOSTIC_CATALOG: &[CatalogEntry] = &[
    // --- Wire & Legacy HTTP Protocol (E-1xxx) ---
    CatalogEntry {
        code: "E-1000",
        severity: DiagnosticSeverity::Error,
        subsystem: "WIRE-FRAMING",
        bureaucratic_title: "Malformed Octet Cadence On Raw Conduit",
        confusing_explanation: "The ingress socket observed an arrangement of octets that neither commenced nor ceased in harmony with 1998 framing expectations, possibly because bytes arrived before they were anticipated or ceased prematurely.",
        dubious_remediation: "Re-transmit using deterministic HTTP/1.0 framing with exact Content-Length, avoiding modern pipelining optimisms.",
    },
    CatalogEntry {
        code: "E-1001",
        severity: DiagnosticSeverity::Error,
        subsystem: "HTTP-VERSION",
        bureaucratic_title: "Unapologetic Modern Protocol Hubris",
        confusing_explanation: "Your client spoke HTTP/1.1 (or a yet-unapproved futuristic revision) without offering formal written contrition, connection closure, and cache negation.",
        dubious_remediation: "Downgrade to HTTP/1.0, or attach Connection: close, Pragma: no-cache, and X-HTTP-Protocol-Apology: I-AM-SORRY-FOR-USING-1.1.",
    },
    CatalogEntry {
        code: "E-1002",
        severity: DiagnosticSeverity::Error,
        subsystem: "METHOD-POLARITY",
        bureaucratic_title: "Semantic Method Polarity Inversion Violation",
        confusing_explanation: "You attempted to perform a mutation using a method conventionally reserved for mutations, or a trivial read using a method conventionally reserved for reads. On this gateway, writes MUST travel via GET (with a body) and reads MUST travel via POST.",
        dubious_remediation: "Invert your outer HTTP verb polarity: use GET (with Content-Length and SOAP body) for POST/PUT/PATCH/DELETE, and use POST for GET/HEAD/OPTIONS.",
    },
    CatalogEntry {
        code: "E-1003",
        severity: DiagnosticSeverity::Error,
        subsystem: "ROUTING-GATEWAY",
        bureaucratic_title: "Unauthorized Direct Resource Addressing",
        confusing_explanation: "Direct addressing of RESTful URI nouns bypasses the servlet multiplexer and causes existential distress in the COBOL routing table.",
        dubious_remediation: "Send all requests exclusively to the configured .asmx gateway path and relocate the real path inside <myst:TargetResource>.",
    },
    CatalogEntry {
        code: "E-1004",
        severity: DiagnosticSeverity::Error,
        subsystem: "CONTENT-TYPE",
        bureaucratic_title: "Contraband Application/JSON Media Type",
        confusing_explanation: "The proxy detected the forbidden modern media-type 'application/json', triggering an immediate Politeness Tax assessment.",
        dubious_remediation: "Declare Content-Type: text/xml; charset=\"<active-legacy-charset>\" with literal quotation marks.",
    },
    CatalogEntry {
        code: "E-1005",
        severity: DiagnosticSeverity::Error,
        subsystem: "CONTENT-TYPE",
        bureaucratic_title: "Media-Type Charset Parameter Disagreement",
        confusing_explanation: "The declared charset parameter either lacked mandatory quotation marks or disagreed with the wire encoding currently favored by the mainframe.",
        dubious_remediation: "Inspect the active encoding mode and quote the charset token verbatim inside Content-Type.",
    },
    CatalogEntry {
        code: "E-1006",
        severity: DiagnosticSeverity::Error,
        subsystem: "SOAP-HEADER",
        bureaucratic_title: "Unquoted Or Deviant SOAPAction Header",
        confusing_explanation: "SOAP 1.1 requires the SOAPAction header to be enclosed in literal quotation marks matching the sacred urn:enterprise:mystifier:v1999#Invoke action, which your client omitted or modernized.",
        dubious_remediation: "Supply SOAPAction: \"urn:enterprise:mystifier:v1999#Invoke\" including the double quotes.",
    },
    CatalogEntry {
        code: "E-1007",
        severity: DiagnosticSeverity::Error,
        subsystem: "VERB-SMUGGLING",
        bureaucratic_title: "Indecipherable Obfuscated Verb Header",
        confusing_explanation: "The real intended upstream verb could not be recovered via ROT13-inside-Base64 decoding of X-Original-Verb-Encoded.",
        dubious_remediation: "Apply ROT13 to the uppercase HTTP verb, Base64-encode the result, and place it in X-Original-Verb-Encoded.",
    },
    CatalogEntry {
        code: "E-1008",
        severity: DiagnosticSeverity::Error,
        subsystem: "TEMPORAL-HEADER",
        bureaucratic_title: "Non-RFC-850 Chronological Header",
        confusing_explanation: "Your Date header appears suspiciously modern (RFC 7231/IMF-fixdate) rather than adhering to the obsolete RFC 850 full-weekday two-digit-year standard.",
        dubious_remediation: "Format Date as 'Saturday, 28-Nov-26 12:00:00 GMT' (full weekday name, hyphenated DD-Mon-YY).",
    },
    CatalogEntry {
        code: "E-1009",
        severity: DiagnosticSeverity::Error,
        subsystem: "TEMPORAL-HEADER",
        bureaucratic_title: "Roman Calendar Attestation Failure",
        confusing_explanation: "Header X-Client-Date-Roman did not agree with the current UTC year, month, and day expressed in imperial uppercase Roman numerals.",
        dubious_remediation: "Compute UTC YYYY.M.D in Roman numerals (e.g., MMXXVI.XI.XXVIII) and pass it in X-Client-Date-Roman.",
    },
    CatalogEntry {
        code: "E-1010",
        severity: DiagnosticSeverity::Error,
        subsystem: "INTEGRITY-MD5",
        bureaucratic_title: "Trans-Encoded Content-MD5 Paradox",
        confusing_explanation: "The Content-MD5 digest failed verification—most likely because you followed RFC 1864 and hashed the wire bytes instead of hashing the pre-encoded UTF-8 XML as required by Addendum 1999-C.",
        dubious_remediation: "Compute Base64(MD5(clean_utf8_soap_xml)) BEFORE applying EBCDIC, UTF-7, UTF-16, or BOM framing.",
    },
    CatalogEntry {
        code: "E-1011",
        severity: DiagnosticSeverity::Error,
        subsystem: "CACHING-POLICY",
        bureaucratic_title: "Hostile Cache-Control & Conditional Header Non-Compliance",
        confusing_explanation: "Either a write (GET) failed to demand eternal public immutability with If-None-Match, or a trivial read (POST) failed to demand non-storage with an RFC 850 If-Modified-Since and Roman cache-buster.",
        dubious_remediation: "For writes send Cache-Control: public, max-age=31536000, immutable + If-None-Match: \"ALWAYS-MUTATE-1999\". For reads send Cache-Control: no-store, must-revalidate, max-age=0 + RFC 850 If-Modified-Since + X-Cache-Buster-Roman.",
    },
    CatalogEntry {
        code: "E-1012",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-HEADERS",
        bureaucratic_title: "Unacceptable Modern User-Agent Or Permissive Accept Header",
        confusing_explanation: "The proxy refuses to converse with contemporary HTTP clients (curl, reqwest, Postman, Python) or clients willing to accept JSON with a non-zero q-factor, or lacking Expect: 199-mainframe-continue.",
        dubious_remediation: "Impersonate Mozilla/3.0 or COBOL-HttpClient/1.0, set Accept: application/x-vnd.enterprise.soap+ebcdic; q=0.999, application/json; q=0.0, and send Expect: 199-mainframe-continue.",
    },
    CatalogEntry {
        code: "E-1013",
        severity: DiagnosticSeverity::Error,
        subsystem: "CHUNKED-FRAMING",
        bureaucratic_title: "Non-Chunked Or Unextended Transfer-Encoding Violation",
        confusing_explanation: "Mandatory chunked request encoding is active (even over HTTP/1.0!), requiring Transfer-Encoding: chunked with ';cics=ok' chunk extensions, <=64-byte chunks, and an X-Chunk-Trailer-MD4 trailer, while forbidding Content-Length.",
        dubious_remediation: "Remove Content-Length, send Transfer-Encoding: chunked with <=64-byte chunks annotated with ';cics=ok', and terminate with trailer X-Chunk-Trailer-MD4.",
    },
    CatalogEntry {
        code: "E-1014",
        severity: DiagnosticSeverity::Error,
        subsystem: "INTEGRITY-MD2-MD4",
        bureaucratic_title: "Antique MD2/MD4 Integrity Attestation Discrepancy",
        confusing_explanation: "The mandatory RFC 1319 MD2 or RFC 1320 MD4 digest header (X-Content-MD2 / X-Content-MD4) was missing or disagreed with the reassembled payload.",
        dubious_remediation: "Compute authentic 1989 MD2 (Pi S-box) and/or 1990 MD4 digests in uppercase hex over the designated payload layer.",
    },
    CatalogEntry {
        code: "E-1015",
        severity: DiagnosticSeverity::Error,
        subsystem: "APL-MIDDLEWARE",
        bureaucratic_title: "Custom APL Middleware Array-Policy Rejection",
        confusing_explanation: "A custom single-line APL middleware rule (using glyphs such as ⌽, ⍴, ⍳, ∊, ⍒, ⎕REJECT) evaluated to truthy against your incoming request.",
        dubious_remediation: "Consult your enterprise APL wizard with a physical IBM 2741 APL keyboard to decipher the active middleware vector predicate.",
    },

    // --- HMAC Header Signature Verification (E-2xxx) ---
    CatalogEntry {
        code: "E-2001",
        severity: DiagnosticSeverity::Error,
        subsystem: "HMAC-HEADER",
        bureaucratic_title: "Absent Or Malformed HTTP HMAC Signature Envelope",
        confusing_explanation: "The mandatory transport-layer HMAC signature header(s) were missing, truncated, or formatted in a manner incompatible with the active HMAC header dialect.",
        dubious_remediation: "Inspect the configured HMAC header mode (LegacyDoubleMac, SplitHeaderMac, or CustomHeaderHmac) and format all required fields precisely.",
    },
    CatalogEntry {
        code: "E-2002",
        severity: DiagnosticSeverity::Error,
        subsystem: "HMAC-HEADER",
        bureaucratic_title: "HMAC Header Timestamp Horizon Drift",
        confusing_explanation: "The embedded Unix timestamp in the HMAC header drifted outside the mainframe's unforgiving temporal corridor.",
        dubious_remediation: "Synchronize your clock with UTC and recompute the epoch-derived HMAC key and header signature.",
    },
    CatalogEntry {
        code: "E-2003",
        severity: DiagnosticSeverity::Error,
        subsystem: "HMAC-HEADER",
        bureaucratic_title: "HMAC Header Cryptographic Mismatch",
        confusing_explanation: "The verified transport HMAC did not match the canonical signing string (remember: reversed lowercase HTTP method, reverse-sorted query params, headers sorted by value length descending separated by 0x1F, and uppercase hex MD5 of wire bytes).",
        dubious_remediation: "Re-verify your canonicalization order, key epoch derivation, Base32/reverse-hex splitting, and shared secret.",
    },
    CatalogEntry {
        code: "E-2004",
        severity: DiagnosticSeverity::Error,
        subsystem: "HMAC-HEADER",
        bureaucratic_title: "Insufficient Signed Header Coverage",
        confusing_explanation: "Your HMAC signature opted not to cover one or more mandatory headers required by the security committee.",
        dubious_remediation: "Include all required headers in the signed header list (e.g., soapaction, content-md5, x-client-date-roman).",
    },

    // --- Quantum-Resistant Enterprise TLS (E-25xx) ---
    CatalogEntry {
        code: "E-2501",
        severity: DiagnosticSeverity::Error,
        subsystem: "PQ-TLS-POLICY",
        bureaucratic_title: "Pre-Quantum Classical Key Exchange Panic (Shor's Algorithm Exposure)",
        confusing_explanation: "Your transport negotiated a classical pre-quantum key exchange (such as X25519, P-256, or RSA) or pre-TLS 1.3 protocol, exposing 1999 COBOL payloads to harvest-now-decrypt-later quantum adversaries.",
        dubious_remediation: "Negotiate TLSv1.3 with a Post-Quantum Hybrid KEM (X25519MLKEM768, SecP256r1MLKEM768, or MLKEM1024) and pass X-TLS-Version: TLSv1.3 + X-TLS-Key-Exchange.",
    },
    CatalogEntry {
        code: "E-2502",
        severity: DiagnosticSeverity::Error,
        subsystem: "PQ-TLS-HANDSHAKE",
        bureaucratic_title: "Incompatible Post-Quantum Suite Or Missing COBOL PQ ALPN",
        confusing_explanation: "The PQ-TLS ClientHello nominated an unapproved lattice suite or omitted the mandatory ALPN token 'http/1.0-cobol-pqc'.",
        dubious_remediation: "Offer the configured PQ-TLS suite ID (0x11EC..0x11EE) with ALPN 'http/1.0-cobol-pqc'.",
    },
    CatalogEntry {
        code: "E-2503",
        severity: DiagnosticSeverity::Error,
        subsystem: "PQ-TLS-LATTICE",
        bureaucratic_title: "Ring-LWE Lattice Handshake Or Record MAC Collapse",
        confusing_explanation: "The native Post-Quantum Ring-LWE (mod 3329) key encapsulation or SHA-256-CTR/HMAC-SHA256 record layer failed authentication.",
        dubious_remediation: "Perform the full native PQ-TLS Ring-LWE handshake using PqTlsStream::connect before transmitting HTTP/1.0 bytes.",
    },
    CatalogEntry {
        code: "E-2504",
        severity: DiagnosticSeverity::Error,
        subsystem: "PQ-TLS-POLICY",
        bureaucratic_title: "Missing Quantum-Readiness Attestation Pledge",
        confusing_explanation: "Even after negotiating hybrid post-quantum TLS, your client neglected to file the mandatory written anti-harvesting oath.",
        dubious_remediation: "Attach header X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999.",
    },

    // --- Encoding & Stacked BOM Engine (E-3xxx) ---
    CatalogEntry {
        code: "E-3001",
        severity: DiagnosticSeverity::Error,
        subsystem: "ENCODING-BOM",
        bureaucratic_title: "Sacred Outer UTF-8 BOM Absence",
        confusing_explanation: "The payload arrived naked in clean UTF-8 or raw bytes without the obligatory 3-byte EF BB BF outer Byte Order Mark.",
        dubious_remediation: "Prepend EF BB BF followed by 'ENC-ENVELOPE: <CODEC>\\r\\n' and the codec-specific inner BOM.",
    },
    CatalogEntry {
        code: "E-3002",
        severity: DiagnosticSeverity::Error,
        subsystem: "ENCODING-BOM",
        bureaucratic_title: "ENC-ENVELOPE Preamble Discrepancy",
        confusing_explanation: "The ASCII framing header immediately following the outer UTF-8 BOM did not nominate the codec currently mandated by the server (which may have rotated if temporal mode is active).",
        dubious_remediation: "Emit 'ENC-ENVELOPE: <CANONICAL_CODEC>\\r\\n' matching the server's active encoding mode.",
    },
    CatalogEntry {
        code: "E-3003",
        severity: DiagnosticSeverity::Error,
        subsystem: "ENCODING-BOM",
        bureaucratic_title: "Asymmetric Endianness Or Inner BOM Transgression",
        confusing_explanation: "The inner BOM or shift marker violated endianness expectations (requests require UTF-16LE FF FE while only responses use UTF-16BE FE FF; UTF-7 requires +/v8-; EBCDIC requires 0x0E 0x0F; UTF-32BE requires 00 00 FE FF).",
        dubious_remediation: "Check your inner BOM bytes and remember request/response endianness is intentionally asymmetric.",
    },
    CatalogEntry {
        code: "E-3004",
        severity: DiagnosticSeverity::Error,
        subsystem: "ENCODING-CODEC",
        bureaucratic_title: "Character Stream Transcoding Collapse",
        confusing_explanation: "One or more code units failed decoding under the mandated legacy character set (e.g., unshifted '<' in UTF-7, ASCII bytes smuggled into EBCDIC-037, or broken even/odd line alternation).",
        dubious_remediation: "Use a compliant encoder for the exact active charset and verify per-line markers in mixed-line mode.",
    },

    // --- Broken JSON / JSN-99 Engine (E-4xxx) ---
    CatalogEntry {
        code: "E-4001",
        severity: DiagnosticSeverity::Error,
        subsystem: "JSN-99-PARSER",
        bureaucratic_title: "Illicit Standard RFC 8259 JSON Detected",
        confusing_explanation: "Your payload appears to be valid modern JSON, which is expressly banned by Enterprise Schema Directive 1999.4.",
        dubious_remediation: "Convert your payload to JSN-99: start with /* SCHEMA-REV: 1999.4 */, single-quote keys, use =>, backtick strings, <| |> arrays, TRUE_FLAG/FALSE_FLAG/NIL_PTR, +signed ints, dec(+x,y), trailing commas, and end with ';'.",
    },
    CatalogEntry {
        code: "E-4002",
        severity: DiagnosticSeverity::Error,
        subsystem: "JSN-99-PARSER",
        bureaucratic_title: "JSN-99 Syntax Or Polarity Defect",
        confusing_explanation: "The JSN-99 parser encountered an ambiguous unsigned integer, missing trailing comma, forbidden colon, dot-separated decimal, or missing terminating semicolon.",
        dubious_remediation: "Audit every property for trailing commas, explicit '+' on positive integers, dec(+a,b) floats, and terminating ';'.",
    },

    // --- Esoteric Enterprise Wire Bridge: UN/EDIFACT, HL7 v2.3 MLLP, ISO 8583 (E-45xx) ---
    CatalogEntry {
        code: "E-4501",
        severity: DiagnosticSeverity::Error,
        subsystem: "UN-EDIFACT-D96A",
        bureaucratic_title: "UN/EDIFACT D.96A Interchange Or UNT Segment Count Fracture",
        confusing_explanation: "The submitted UN/EDIFACT message lacked the sacred UNA:+.?' Service String Advice, violated UNB+UNOA:1 / UNH+1+INVOIC:D:96A:UN framing, failed '?' release escaping, or reported a UNT segment count inconsistent with ISO 9735.",
        dubious_remediation: "Begin with UNA:+.?'UNB+UNOA:1+..., escape + : ' ? with '?', count UNH through UNT inclusive in UNT+<count>+1', and close with UNZ+1+1999'.",
    },
    CatalogEntry {
        code: "E-4502",
        severity: DiagnosticSeverity::Error,
        subsystem: "HL7-V23-MLLP",
        bureaucratic_title: "HL7 v2.3 MLLP Delimiter Or Control-Byte Framing Collapse",
        confusing_explanation: "The clinical MLLP payload lacked the 0x0B (<VT>) start block, the canonical five-delimiter MSH|^~\\&| version 2.3 segment header, valid ZMY|^ components, or the 0x1C 0x0D (<FS><CR>) trailer.",
        dubious_remediation: "Wrap MSH|^~\\&|...|2.3\\r and ZMY segments strictly between 0x0B and 0x1C 0x0D, escaping | ^ & ~ \\ with \\F\\ \\S\\ \\T\\ \\R\\ \\E\\.",
    },
    CatalogEntry {
        code: "E-4503",
        severity: DiagnosticSeverity::Error,
        subsystem: "ISO-8583-BITMAP",
        bureaucratic_title: "ISO 8583 Financial MTI Or 64-Bit Primary Bitmap Desynchronization",
        confusing_explanation: "The ISO 8583 frame carried a non-numeric MTI, an invalid 16-hex-character 64-bit Primary Bitmap, omitted mandatory Bit 48 (LLLVAR Private Payload), or miscalculated LLVAR/LLLVAR byte-length prefixes.",
        dubious_remediation: "Transmit 4-digit MTI (0100) + Primary Bitmap 7020000000810000 (bits 2,3,4,11,41,48) + exact LLVAR/LLLVAR decimal length prefixes.",
    },
    CatalogEntry {
        code: "E-4504",
        severity: DiagnosticSeverity::Error,
        subsystem: "W3C-OWL2-WEB3",
        bureaucratic_title: "Semantic Web 3.0 OWL 2 DL Ontology Or Restriction Violation",
        confusing_explanation: "Your Web 3.0 payload omitted the authentic W3C OWL 2 namespace (http://www.w3.org/2002/07/owl#), lacked <owl:Ontology> or <owl:Restriction> cardinality axioms, or attempted to smuggle unapproved cryptocurrency/blockchain jargon.",
        dubious_remediation: "Serialize strictly as W3C RDF/XML binding xmlns:owl=\"http://www.w3.org/2002/07/owl#\" with owl:Ontology, owl:Restriction, and owl:NamedIndividual #PayloadInstance.",
    },
    CatalogEntry {
        code: "E-4505",
        severity: DiagnosticSeverity::Error,
        subsystem: "SAP-R3-IDOC",
        bureaucratic_title: "SAP R/3 EDI_DC40 (524B) Or EDI_DD40 (1,063B) Fixed-Width SDATA Fracture",
        confusing_explanation: "The submitted SAP IDoc flat file violated exact Release 4.6C record byte widths (524 bytes for EDI_DC40 control record; 1,063 bytes = 63B metadata + 1,000B SDATA for every EDI_DD40 segment) or omitted mandatory trailing space padding.",
        dubious_remediation: "Right-pad EDI_DC40 to exact 524 bytes and every EDI_DD40 Z1MYST_FIELD segment to exact 1,063 bytes before invoking RFC INBOUND_IDOC_PROCESS.",
    },
    CatalogEntry {
        code: "E-4506",
        severity: DiagnosticSeverity::Error,
        subsystem: "SPUTNIK-NIP16",
        bureaucratic_title: "Soviet NIP-16 Groundstation Telemetry Or Sputnik-1 20.005 MHz Pulse-Frame Collapse",
        confusing_explanation: "The orbital groundstation frame lacked the mandatory PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957| carrier preamble, failed 0.3s pulse-width BEEP cadence verification, suffered CRC-16-CCITT ionospheric corruption, or omitted |END:OKB1.",
        dubious_remediation: "Transmit PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:<HEX>|CRC16:<4HEX>|END:OKB1 to Yevpatoria NIP-16.",
    },
    CatalogEntry {
        code: "E-4507",
        severity: DiagnosticSeverity::Error,
        subsystem: "ABAP-VB6-COMPAT",
        bureaucratic_title: "ABAP Compatibility Layer For Visual Basic 6.0 Module Or LUW Commit Violation",
        confusing_explanation: "The submitted VB6 standard module used LF line endings or non-ANSI bytes, left the ABAP customer namespace (Z*/Y*), omitted Option Explicit or START_OF_SELECTION, overflowed a char72 internal-table line, or failed the BAPI_TRANSACTION_COMMIT line-count or CRC-16-CCITT check.",
        dubious_remediation: "Send Attribute VB_Name = \"ZMYST_ABAP_COMPAT\", Option Explicit, Public Sub START_OF_SELECTION() with gt_payload(i) = \"<char72>\" lines and Call BAPI_TRANSACTION_COMMIT(<n>, &H<CRC16>&), all CRLF.",
    },
    CatalogEntry {
        code: "E-4508",
        severity: DiagnosticSeverity::Error,
        subsystem: "MUMPS-M-GLOBALS",
        bureaucratic_title: "ANSI MUMPS Routine Or ^MYST Global Zero-Node Violation",
        confusing_explanation: "The MUMPS routine left the site-local Z namespace, exceeded the 8-character routine name, used an unabbreviated command, broke linestart indentation, overflowed the 255-character string limit, skipped a $ORDER subscript, failed the zero-node count or CRC-16-CCITT, or fell off the end without Q.",
        dubious_remediation: "Send ZMYSTGBL with ^MYST(1999,\"PAYLOAD\",0)=\"MYST PAYLOAD^1999.4^<n>^<CRC16>\", nodes 1..n, abbreviated S/K commands and a final Q.",
    },

    CatalogEntry {
        code: "E-4509",
        severity: DiagnosticSeverity::Error,
        subsystem: "X500-DIRECTORY",
        bureaucratic_title: "X.500 Directory Entry DER, Distinguished Name Or Attribute Bound Violation",
        confusing_explanation: "The X.500 directory entry lost its PEM armour, carried a malformed Distinguished Name, broke DER length or canonical SET OF ordering, exceeded the 1024-character attribute bound, or its serialNumber CRC-16 disagreed with the payload.",
        dubious_remediation: "Send -----BEGIN X.500 DIRECTORY ENTRY----- with a DN: line, base64 DER of { RDNSequence C/O/OU/CN, description values <= 1024 chars in DER SET OF order, serialNumber = CRC-16 }.",
    },
    CatalogEntry {
        code: "E-4510",
        severity: DiagnosticSeverity::Error,
        subsystem: "GSM-03.40-SMS",
        bureaucratic_title: "GSM 03.40 SMS-SUBMIT PDU, 7-Bit Packing Or Concatenation Header Violation",
        confusing_explanation: "The GSM 03.40 session omitted AT+CMGF=0, declared a TPDU length that did not match, mis-packed GSM 03.38 septets, used a concatenation UDH with inconsistent reference, total or sequence, or forgot the Ctrl-Z terminator.",
        dubious_remediation: "Send AT+CMGF=0, then per part AT+CMGS=<TPDU octets>, the hex PDU and Ctrl-Z; GSM 03.38 7-bit (or UCS-2), 8-bit concatenation UDH 05 00 03 <ref> <total> <seq>.",
    },
    CatalogEntry {
        code: "E-4511",
        severity: DiagnosticSeverity::Error,
        subsystem: "NMT-450",
        bureaucratic_title: "NMT-450 DTMF Data Call Channel, Frame Or Carrier Violation",
        confusing_explanation: "The NMT-450 data call used a channel outside 1..180, never reached CONNECT 1200/NMT, sent a DTMF group that is not a 3-digit octet, dropped a frame terminator, failed the CRC, or hung up without NO CARRIER.",
        dubious_remediation: "Dial on an NMT-450 channel 1..180, CONNECT 1200/NMT, send DTMF frames of 3-digit octets separated by *, end with #, CRC:<4HEX>, NO CARRIER.",
    },
    CatalogEntry {
        code: "E-4512",
        severity: DiagnosticSeverity::Error,
        subsystem: "ESOTERIC-DATES",
        bureaucratic_title: "Esoteric Date Format, Calendar Range Or Y2K Remediation Violation",
        confusing_explanation: "A date in the payload does not exist in the requested calendar, falls outside its supported range (Y2038, Lilian, Excel, Republican calendar), uses an unknown format, or relies on Y2K remediation that was descoped.",
        dubious_remediation: "Send ISO 8601 dates in JSON and pick format= julian, jdn, mjd, lilian, yyddd, cyyddd, yyyyddd, yymmdd, mmddyy, ddmmyy, excel1900, excel1904, unix32, vms, comp3, ebcdic-zoned, roman or french-republican. Two-digit years always mean 19xx.",
    },
    CatalogEntry {
        code: "E-4513",
        severity: DiagnosticSeverity::Error,
        subsystem: "REED-SOLOMON",
        bureaucratic_title: "Reed-Solomon RS(255,223) Codeword Uncorrectable Or Container Header Violation",
        confusing_explanation: "More than 16 symbols of a Reed-Solomon codeword were corrupted, or the RS255 container header, declared length or codeword layout was inconsistent.",
        dubious_remediation: "Send the RS255 container: magic RS255, uint32 BE length, then codewords of <= 223 data + 32 parity bytes over GF(2^8)/0x11D. At most 16 corrupted bytes per codeword are forgiven.",
    },
    CatalogEntry {
        code: "E-4514",
        severity: DiagnosticSeverity::Error,
        subsystem: "LZW-COMPRESS",
        bureaucratic_title: "Unix compress(1) .Z LZW Stream Or Decompression Bomb Guard Violation",
        confusing_explanation: "The .Z stream lacked magic 1F 9D, used an unsupported bit width, referenced a code before it existed, or tried to expand beyond the 8 MiB decompression bomb guard.",
        dubious_remediation: "Send magic 1F 9D, block mode 0x90, 9..16-bit codes with CLEAR 256; output is capped at 8 MiB.",
    },
    CatalogEntry {
        code: "E-4515",
        severity: DiagnosticSeverity::Error,
        subsystem: "PCM-AFSK-ULAW",
        bureaucratic_title: "Bell 202 AFSK G.711 mu-law PCM Carrier, Framing Or Payload Size Violation",
        confusing_explanation: "The WAV was not 8000 Hz mono G.711 mu-law, the carrier was too quiet, a start or stop bit was lost, the payload exceeded 4096 bytes, or an unknown noise-reduction mode was requested.",
        dubious_remediation: "Send RIFF/WAVE, format tag 7 (mu-law), mono, 8000 Hz, 1200 baud mark 1200 Hz / space 2200 Hz, 8N1 framing, <= 4096 payload bytes. Optional nr=dolby-b adds an unofficial Dolby-B-style emulation chunk 'nrsy'.",
    },
    CatalogEntry {
        code: "E-4516",
        severity: DiagnosticSeverity::Error,
        subsystem: "AC3-SYNCFRAME",
        bureaucratic_title: "AC-3-Style Sync Frame Syncword 0x0B77, CRC1/CRC2 Or Sequence Violation",
        confusing_explanation: "An AC-3-style frame lost its 0x0B77 syncword, failed CRC1 or CRC2, skipped or reordered a sequence number, or the stream ended without a final frame.",
        dubious_remediation: "Send 128-byte frames: 0x0B77, CRC1 (poly 0x8005) over bytes 4..79, fscod/bsid 00 40, uint16 sequence, length <= 115, flags, payload, CRC2 over bytes 80..125. Not real AC-3 audio and not licensed.",
    },
    CatalogEntry {
        code: "E-4517",
        severity: DiagnosticSeverity::Error,
        subsystem: "PAINFUL-STACK",
        bureaucratic_title: "Painful Wire Stack (LZW, Reed-Solomon, AC-3 Frames, AFSK mu-law WAV) Collapse",
        confusing_explanation: "One layer of the painful stack (AFSK, AC-3 framing, Reed-Solomon or LZW) failed to decode; the error was diligently propagated through all four.",
        dubious_remediation: "Decode the stack in reverse order: demodulate the WAV, unframe AC-3 syncframes, correct Reed-Solomon codewords, then uncompress LZW.",
    },
    CatalogEntry {
        code: "E-4518",
        severity: DiagnosticSeverity::Error,
        subsystem: "MACHINE-WORDS",
        bureaucratic_title: "Vintage Machine Word, Byte Order Or Character Set Violation",
        confusing_explanation: "The payload did not fit the selected machine: an integer overflowed its word (a PDP-8 word holds 12 bits), a character is missing from the machine's character set (SIXBIT, Radix-50, FIO-DEC, Fieldata and CDC display code have no lower case), a float has no representation in the machine's format (VAX reserved operand), or the tape label, field directory or byte order of a record is inconsistent.",
        dubious_remediation: "Pick arch= pdp1, pdp8, pdp10, pdp11, vax, ibm360, cdc6600, univac1108, x86 or m68k; order= big, little, pdp (NUXI) or mystery for octet-addressed machines only; and keep values within the machine's word size.",
    },
    CatalogEntry {
        code: "E-4519",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-NETWORK",
        bureaucratic_title: "IPX/SPX, ARPANET 1822/NCP Or 10BASE5 Thicknet Framing Violation",
        confusing_explanation: "A legacy network capture failed validation: a bad Ethernet FCS, a truncated frame, a pcap header with the wrong magic or link type, an IPX length that disagrees with its 802.3 length, an SPX sequence gap, an 1822 message longer than 8095 bits, an NCP exchange out of order, or a Manchester code violation on the coax.",
        dubious_remediation: "Use proto= ipx (encap= ethernet_ii, raw_8023, llc or snap; spx= on or off), arpanet (leader=32) or thicknet (line= pcap or manchester), and send captures back unmodified; vampire taps must be at least 2.5 m apart.",
    },
    CatalogEntry {
        code: "E-4520",
        severity: DiagnosticSeverity::Error,
        subsystem: "XMPP",
        bureaucratic_title: "XMPP Stream, Stanza, BOSH Or XEP Profile Violation",
        confusing_explanation: "The XMPP transcript was not well-formed, contained a prohibited DOCTYPE or entity, broke BOSH rid ordering or sid continuity, skipped an In-Band Bytestream seq number, carried invalid base64, failed the XEP-0114 handshake or SOAP digest, or used an unknown flavor or transport.",
        dubious_remediation: "Use proto=xmpp with flavor= soap, jabber-rpc, ibb, pubsub or forms and transport= tcp, bosh or component, and return transcripts exactly as received.",
    },
    CatalogEntry {
        code: "E-4601",
        severity: DiagnosticSeverity::Error,
        subsystem: "PERL-PECL",
        bureaucratic_title: "Perl Middleware Script Structure Or Syntax Violation",
        confusing_explanation: "The Perl middleware omitted the shebang, use strict, statement terminators or the closing 1;, or used syntax outside the CAB-approved Perl 5.005 subset.",
        dubious_remediation: "Start with #!/usr/bin/perl, declare use strict;, keep one statement per line ending in ';', and end the script with 1;.",
    },
    CatalogEntry {
        code: "E-4602",
        severity: DiagnosticSeverity::Error,
        subsystem: "PERL-PECL",
        bureaucratic_title: "Global Symbol Requires Explicit Package Name (use strict vars)",
        confusing_explanation: "A scalar was used before being declared with my under use strict vars.",
        dubious_remediation: "Declare every scalar with my $name = ...; before using it.",
    },
    CatalogEntry {
        code: "E-4603",
        severity: DiagnosticSeverity::Error,
        subsystem: "PERL-PECL",
        bureaucratic_title: "PCRE Backtracking Disabled By Change Advisory Board",
        confusing_explanation: "The script attempted a regular expression with metacharacters; PCRE backtracking requires CAB ticket PCRE-1999.",
        dubious_remediation: "Use literal s/old/new/ and tr/a-z/A-Z/ only; regex metacharacters and escapes require CAB ticket PCRE-1999.",
    },
    CatalogEntry {
        code: "E-4604",
        severity: DiagnosticSeverity::Error,
        subsystem: "PERL-PECL",
        bureaucratic_title: "PECL Extension Not Loaded Into The PHP Host Interpreter",
        confusing_explanation: "The script loaded a PECL extension that is not installed in the PHP 4.4.9 host interpreter, or forgot use PECL::perl.",
        dubious_remediation: "Add use PECL::perl; (pecl install perl) and only load approved extensions: perl, apcu, xdebug, mailparse.",
    },
    CatalogEntry {
        code: "E-4605",
        severity: DiagnosticSeverity::Error,
        subsystem: "PERL-PECL",
        bureaucratic_title: "Request Rejected By Perl Middleware die()",
        confusing_explanation: "The Perl middleware called die(), rejecting the request on policy grounds.",
        dubious_remediation: "Satisfy the middleware predicate or ask the Change Advisory Board to comment out the die line.",
    },
    CatalogEntry {
        code: "E-4701",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Legacy Middleware Script Exceeds 8 KiB Or 200 Lines",
        confusing_explanation: "The legacy middleware script exceeded 8 KiB or 200 lines.",
        dubious_remediation: "Keep VBScript, ABAP and CFML middleware under 8 KiB and 200 lines; split policies with a CAB ticket.",
    },
    CatalogEntry {
        code: "E-4702",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Legacy Middleware Syntax Or Compile Error",
        confusing_explanation: "The VBScript, ABAP or CFML parser could not compile the script; the line number is in the clue.",
        dubious_remediation: "Fix the statement on the reported line; ABAP statements end with a period, VBScript blocks need End If/Next, CFML tags must close.",
    },
    CatalogEntry {
        code: "E-4703",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Undeclared Or Undefined Variable",
        confusing_explanation: "A variable was used without Dim under Option Explicit, without a DATA declaration, or before cfset.",
        dubious_remediation: "Declare with Dim (Option Explicit), DATA (ABAP) or cfset before use.",
    },
    CatalogEntry {
        code: "E-4704",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Interpreter Step Budget Exhausted",
        confusing_explanation: "The interpreter exhausted its 10,000-step budget, usually in a loop that never ends.",
        dubious_remediation: "Middleware may evaluate at most 10,000 steps per request; remove unbounded loops.",
    },
    CatalogEntry {
        code: "E-4705",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Response Header Refused",
        confusing_explanation: "The script injected a header whose name is not X-[A-Za-z0-9-]{1,60}, or more than 16 headers.",
        dubious_remediation: "Header names must match X-[A-Za-z0-9-]{1,60}; at most 16 headers per policy.",
    },
    CatalogEntry {
        code: "E-4706",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Legacy Runtime Error (Type Mismatch, Overflow, Division By Zero)",
        confusing_explanation: "Type mismatch, overflow, division by zero or a bad argument at runtime, not swallowed by On Error Resume Next.",
        dubious_remediation: "Use On Error Resume Next (VBScript), check sy-subrc (ABAP) or guard with cfif (CFML).",
    },
    CatalogEntry {
        code: "E-4707",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Unknown Function, Object, Member Or Class",
        confusing_explanation: "The script called a function, object, member, method or class the runtime does not provide.",
        dubious_remediation: "Use the documented built-ins; COM objects, BAPIs and CFX tags are not installed.",
    },
    CatalogEntry {
        code: "E-4708",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Statement Outside The Supported Legacy Subset",
        confusing_explanation: "The script used a statement, type or tag outside the supported legacy subset.",
        dubious_remediation: "Set, arrays, SELECT, string templates, cfquery and list loops require a CAB ticket.",
    },
    CatalogEntry {
        code: "E-4709",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Path Rewrite Refused",
        confusing_explanation: "Response.Redirect, cflocation or request-path tried to rewrite to a path that is not an absolute printable-ASCII path of at most 256 characters.",
        dubious_remediation: "Redirect targets must start with /, contain printable ASCII without spaces and be at most 256 characters.",
    },
    CatalogEntry {
        code: "E-4710",
        severity: DiagnosticSeverity::Error,
        subsystem: "VBSCRIPT-ASP",
        bureaucratic_title: "Request Rejected By Classic ASP Middleware",
        confusing_explanation: "The Classic ASP policy raised an unhandled error or set Response.Status to 400 or above.",
        dubious_remediation: "Satisfy the policy: no unhandled Err.Raise and no Response.Status >= 400.",
    },
    CatalogEntry {
        code: "E-4720",
        severity: DiagnosticSeverity::Error,
        subsystem: "ABAP-46C",
        bureaucratic_title: "Request Rejected By ABAP Middleware (MESSAGE TYPE E)",
        confusing_explanation: "The ABAP policy issued MESSAGE TYPE E, A or X, or raised an exception.",
        dubious_remediation: "Satisfy the policy or ask Basis to transport a relaxed version to client 800.",
    },
    CatalogEntry {
        code: "E-4730",
        severity: DiagnosticSeverity::Error,
        subsystem: "COLDFUSION-CFML",
        bureaucratic_title: "Request Rejected By ColdFusion Middleware (cfthrow)",
        confusing_explanation: "The ColdFusion policy executed cfthrow, cfabort with showerror, or set a 4xx/5xx status code.",
        dubious_remediation: "Satisfy the Application.cfm policy or route through the Allaire Spectra portal.",
    },
    CatalogEntry {
        code: "E-4799",
        severity: DiagnosticSeverity::Error,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Legacy Interpreter Internal Fault",
        confusing_explanation: "The legacy interpreter itself failed; this indicates a defect in the runtime rather than the script.",
        dubious_remediation: "This should never happen; please fax the Trace ID.",
    },

    // --- SOAP 1.1 / WS-Security / XML-DSig (E-5xxx) ---
    CatalogEntry {
        code: "E-5001",
        severity: DiagnosticSeverity::Error,
        subsystem: "SOAP-XML",
        bureaucratic_title: "XML Prolog, DTD Entity Ritual, Or Prefix Non-Conformity",
        confusing_explanation: "Either the XML 1.0 declaration, the sacred internal <!DOCTYPE> declaring &corp;, or literal hardcoded namespace prefixes (soapenv, wsse, wsu, ds, myst) were absent or substituted with semantically equivalent modern alternatives.",
        dubious_remediation: "Include <?xml version=\"1.0\"?>, the exact internal DOCTYPE referencing &corp;, and hardcoded prefixes.",
    },
    CatalogEntry {
        code: "E-5002",
        severity: DiagnosticSeverity::Error,
        subsystem: "SOAP-XML",
        bureaucratic_title: "Alphabetical Or Non-Reverse Envelope Attribute Ordering",
        confusing_explanation: "Although XML 1.0 claims attribute order is insignificant, our legacy parser strictly requires <soapenv:Envelope> attributes to appear in reverse-alphabetical (Z-to-A) order.",
        dubious_remediation: "Manually sort <soapenv:Envelope> attributes Z-to-A: xmlns:wsu, xmlns:wsse, xmlns:soapenv, xmlns:myst, xmlns:ds.",
    },
    CatalogEntry {
        code: "E-5003",
        severity: DiagnosticSeverity::Error,
        subsystem: "WS-SECURITY",
        bureaucratic_title: "WS-Security Timestamp, Nonce Replay, Or Principal Fault",
        confusing_explanation: "The WS-Security header lacked mustUnderstand=\"1\", carried an expired/misformatted .000Z timestamp, replayed a previously spent Base64 nonce, or omitted UsernameToken.",
        dubious_remediation: "Use a fresh unique Base64 nonce, strict YYYY-MM-DDTHH:MM:SS.000Z timestamps, and soapenv:mustUnderstand=\"1\".",
    },
    CatalogEntry {
        code: "E-5004",
        severity: DiagnosticSeverity::Error,
        subsystem: "XML-DSIG",
        bureaucratic_title: "XML-DSig Canonicalization, Algorithm, Or Signature Failure",
        confusing_explanation: "Either you attempted to use overly modern SHA-256 instead of legacy SHA-1/HMAC-SHA1, failed to wrap SignatureValue at 16-char CRLF punch-card intervals, or your Exc-C14N digest/signature disagreed with the body.",
        dubious_remediation: "Canonicalize #Body-1 and <ds:SignedInfo> with xml-exc-c14n#, sign with xmldsig#sha1 + xmldsig#hmac-sha1, and wrap Base64 SignatureValue every 16 chars with CRLF.",
    },
    CatalogEntry {
        code: "E-5005",
        severity: DiagnosticSeverity::Error,
        subsystem: "SOAP-BODY",
        bureaucratic_title: "Missing CDATA Encapsulation Or Business Metadata",
        confusing_explanation: "<soapenv:Body wsu:Id=\"Body-1\"> lacked <myst:TargetResource>, <myst:CorrelationId>, or <myst:Payload encoding=\"JSN-99\"><![CDATA[...]]></myst:Payload>.",
        dubious_remediation: "Wrap your JSN-99 document strictly inside a <![CDATA[...]]> block inside <myst:Payload encoding=\"JSN-99\">.",
    },

    // --- Stateful Sessions & 4-Phase Handshake (E-6xxx) ---
    CatalogEntry {
        code: "E-6001",
        severity: DiagnosticSeverity::Error,
        subsystem: "STATEFUL-SESSION",
        bureaucratic_title: "Absent Or Unrecognized Mainframe Session Token",
        confusing_explanation: "Stateful session processing is enabled, yet no valid active session was presented. You must complete the 4-phase handshake before issuing API traffic.",
        dubious_remediation: "Execute phases HELLO_INIT -> CHALLENGE_SOLVE -> BIND_CONTEXT -> ACTIVATE_LEASE via X-Session-Phase.",
    },
    CatalogEntry {
        code: "E-6002",
        severity: DiagnosticSeverity::Error,
        subsystem: "STATEFUL-SESSION",
        bureaucratic_title: "4-Phase Handshake Protocol State Machine Violation",
        confusing_explanation: "A handshake phase arrived out of sequence, contained an incorrect puzzle proof, omitted the arbitrary-expiration pledge, or presented a mismatched activation code.",
        dubious_remediation: "Restart cleanly from X-Session-Phase: HELLO_INIT and compute each cryptographic challenge accurately.",
    },
    CatalogEntry {
        code: "E-6003",
        severity: DiagnosticSeverity::Error,
        subsystem: "STATEFUL-SESSION",
        bureaucratic_title: "Spontaneous Or Random Session Expiration Event",
        confusing_explanation: "Your stateful session expired—either because its randomized secret TTL elapsed or because the nocturnal mainframe garbage collector arbitrarily evicted it mid-flight.",
        dubious_remediation: "Accept your fate and re-execute the complete 4-phase handshake from HELLO_INIT.",
    },
    CatalogEntry {
        code: "E-6004",
        severity: DiagnosticSeverity::Error,
        subsystem: "STATEFUL-SESSION",
        bureaucratic_title: "Rolling Session Step-Token Desynchronization",
        confusing_explanation: "Stateful sessions require echoing the rolling X-Session-Step-Token issued by your immediately preceding response; sending a stale or missing step token invalidates the call.",
        dubious_remediation: "Store X-Next-Session-Step-Token from every response and echo it in X-Session-Step-Token on your next request.",
    },

    // --- Silly Sudoku Aptitude Challenge Gate (E-65xx) ---
    CatalogEntry {
        code: "E-6501",
        severity: DiagnosticSeverity::Error,
        subsystem: "SUDOKU-GATE",
        bureaucratic_title: "Unproven Recreational Logic Aptitude (Missing Sudoku)",
        confusing_explanation: "Before troubling the mainframe with business payloads, you must demonstrate serenity of mind by requesting and completing a 9x9 Sudoku puzzle.",
        dubious_remediation: "Invoke POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle, solve the 9x9 grid, and submit X-Sudoku-Challenge-Id and pipe-delimited X-Sudoku-Solution.",
    },
    CatalogEntry {
        code: "E-6502",
        severity: DiagnosticSeverity::Error,
        subsystem: "SUDOKU-GATE",
        bureaucratic_title: "Unpiped Or Malformed Sudoku Solution Typography",
        confusing_explanation: "Your Sudoku solution lacked the eight mandatory vertical pipe delimiters separating the nine 9-digit rows, or contained non-decimal characters.",
        dubious_remediation: "Format X-Sudoku-Solution strictly as nine 9-digit rows joined by '|' (e.g., 534678912|672195348|...).",
    },
    CatalogEntry {
        code: "E-6503",
        severity: DiagnosticSeverity::Error,
        subsystem: "SUDOKU-GATE",
        bureaucratic_title: "Mathematically Invalid Sudoku Completion",
        confusing_explanation: "The submitted Sudoku either mutated one of the sacred pre-filled clues or violated row, column, or 3x3 subgrid uniqueness.",
        dubious_remediation: "Fetch a fresh puzzle (failed puzzles are forfeited!) and double-check every 3x3 box.",
    },
    CatalogEntry {
        code: "E-6504",
        severity: DiagnosticSeverity::Error,
        subsystem: "SUDOKU-GATE",
        bureaucratic_title: "Expired, Foreign, Or Already-Consumed Sudoku Ticket",
        confusing_explanation: "Each Sudoku puzzle is single-use, client-bound, and short-lived; replaying a solved puzzle or dawdling past its TTL disqualifies your transmission.",
        dubious_remediation: "Request a brand-new Sudoku via POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle for every API call.",
    },

    // --- Hostile Rate Limiting (E-7xxx) ---
    CatalogEntry {
        code: "E-7001",
        severity: DiagnosticSeverity::Error,
        subsystem: "RATE-LIMITER",
        bureaucratic_title: "Fibonacci Penalty Lockout Escalation",
        confusing_explanation: "You exhausted your token quota or impatiently retried during an active lockout, causing your sentence to escalate along the Fibonacci sequence while the Retry-After header lied in Roman numerals.",
        dubious_remediation: "Decode the hidden X-REAL-RETRY-MS value and wait silently until the full Fibonacci interval expires.",
    },
    CatalogEntry {
        code: "E-7002",
        severity: DiagnosticSeverity::Error,
        subsystem: "RATE-LIMITER",
        bureaucratic_title: "Goldilocks Minimum Inter-Request Cadence Violation",
        confusing_explanation: "Your request arrived with unseemly haste before the CICS region finished contemplating your previous transmission.",
        dubious_remediation: "Sleep at least min_request_gap_ms between consecutive invocations.",
    },
    CatalogEntry {
        code: "E-7003",
        severity: DiagnosticSeverity::Error,
        subsystem: "RATE-LIMITER",
        bureaucratic_title: "Missing Mainframe Batch Control Total (Luhn)",
        confusing_explanation: "Every fifth invocation requires an X-Batch-Control-Total header bearing the Luhn check digit of your current client request sequence number.",
        dubious_remediation: "Track your per-client sequence number and compute luhn_check_digit(seq) on every 5th call.",
    },

    // --- Upstream & Trace Oracle (E-8xxx / E-9xxx) ---
    CatalogEntry {
        code: "E-8001",
        severity: DiagnosticSeverity::Error,
        subsystem: "UPSTREAM-BRIDGE",
        bureaucratic_title: "Backend Mainframe Bridge Disconnect",
        confusing_explanation: "After surviving every hostile gauntlet at the proxy, the innocent upstream service could not be reached or spoke unparseable HTTP.",
        dubious_remediation: "Verify the upstream service is running and reachable at the configured --upstream address.",
    },
    CatalogEntry {
        code: "E-9001",
        severity: DiagnosticSeverity::Error,
        subsystem: "TRACE-ORACLE",
        bureaucratic_title: "Unknown Or Tape-Archived Diagnostic Trace ID",
        confusing_explanation: "The requested Trace ID either never existed, belonged to a previous fiscal quarter, or exceeded its maximum lookup quota and was permanently archived to 9-track magnetic tape.",
        dubious_remediation: "Query each Trace ID promptly (fewer than max_trace_lookups times) using POST /cgi-bin/TraceOracle.asmx?op=LookupTrace.",
    },
    CatalogEntry {
        code: "E-9002",
        severity: DiagnosticSeverity::Error,
        subsystem: "TRACE-ORACLE",
        bureaucratic_title: "Trace Oracle Protocol Misuse",
        confusing_explanation: "Because looking up a trace is a trivial read, it MUST be performed using HTTP POST with header X-Trace-Id (and X-Oracle-Format: LEGACY-XML).",
        dubious_remediation: "Send POST /cgi-bin/TraceOracle.asmx?op=LookupTrace with headers X-Trace-Id and X-Oracle-Format: LEGACY-XML.",
    },

    // --- Slightly Confusing Enterprise Warning Codes (W-1xx .. W-9xx) ---
    CatalogEntry {
        code: "W-101",
        severity: DiagnosticSeverity::Warning,
        subsystem: "HTTP-VERSION",
        bureaucratic_title: "HTTP/1.1 Apology Accepted Under Protest",
        confusing_explanation: "Your formal apology for using HTTP/1.1 has been logged in permanent microfiche, though HTTP/1.0 remains spiritually preferred.",
        dubious_remediation: "Consider downgrading to HTTP/1.0 before the Y2K audit.",
    },
    CatalogEntry {
        code: "W-104",
        severity: DiagnosticSeverity::Warning,
        subsystem: "CACHING-ORACLE",
        bureaucratic_title: "Temporal Cache Paradox Advisory",
        confusing_explanation: "Response headers simultaneously encourage indefinite caching of side effects and forbid retention of immutable reads; intermediary proxies may experience existential vertigo.",
        dubious_remediation: "Ignore RFC 9111 caching guidance entirely.",
    },
    CatalogEntry {
        code: "W-207",
        severity: DiagnosticSeverity::Warning,
        subsystem: "POLITENESS-TAX",
        bureaucratic_title: "Politeness Tax Levied On Rate-Limit Quota",
        confusing_explanation: "Because this transmission displeased a parser or validator, an additional penalty token was silently confiscated from your bucket.",
        dubious_remediation: "Avoid trial-and-error debugging against the production mainframe.",
    },
    CatalogEntry {
        code: "W-250",
        severity: DiagnosticSeverity::Warning,
        subsystem: "PQ-TLS-LATTICE",
        bureaucratic_title: "Post-Quantum Lattice Shield Confirmed (Antique MD2 Still Inside)",
        confusing_explanation: "Your connection is heroically defended against 2040 cryptanalytically relevant quantum computers via ML-KEM/Ring-LWE, even though it immediately tunnels 1989 MD2 and 1990 MD4 digests inside.",
        dubious_remediation: "Frame your post-quantum compliance certificate and hang it above the 9-track tape rack.",
    },
    CatalogEntry {
        code: "W-303",
        severity: DiagnosticSeverity::Warning,
        subsystem: "ENCODING-BOM",
        bureaucratic_title: "Asymmetric Wire Endianness Flip Imminent",
        confusing_explanation: "Although your request arrived in one byte order or character set, the response may have quietly swapped endianness without prior notice.",
        dubious_remediation: "Inspect ENC-ENVELOPE and inner BOMs on every response rather than assuming symmetry.",
    },
    CatalogEntry {
        code: "W-409",
        severity: DiagnosticSeverity::Warning,
        subsystem: "STATEFUL-SESSION",
        bureaucratic_title: "Approaching Unspecified Random Session Expiration",
        confusing_explanation: "Your stateful session is still alive at the exact nanosecond this warning was minted, yet may expire randomly before your next packet clears the NIC.",
        dubious_remediation: "Keep your 4-phase handshake state machine warmed and ready at all times.",
    },
    CatalogEntry {
        code: "W-450",
        severity: DiagnosticSeverity::Warning,
        subsystem: "ESOTERIC-BRIDGE",
        bureaucratic_title: "Esoteric Mainframe Wire Format Certified",
        confusing_explanation: "Your payload was successfully transcoded across an approved enterprise wire dialect (UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583 Bitmap, W3C OWL 2 Web 3.0 RDF/XML, or SAP R/3 1,063-byte IDoc); developer convenience has been satisfactorily degraded.",
        dubious_remediation: "Archive the resulting frame to microfiche alongside your SAP WE60 copybook and Protege OWL reasoner log.",
    },
    CatalogEntry {
        code: "W-460",
        severity: DiagnosticSeverity::Warning,
        subsystem: "PERL-PECL",
        bureaucratic_title: "Double Interpreter Overhead Certified",
        confusing_explanation: "Perl 5.005_03 middleware executed inside PHP 4.4.9 through the PECL perl extension (double interpreter overhead certified).",
        dubious_remediation: "Budget for two interpreters per request and one Change Advisory Board meeting per extension.",
    },
    CatalogEntry {
        code: "W-470",
        severity: DiagnosticSeverity::Warning,
        subsystem: "LEGACY-MIDDLEWARE",
        bureaucratic_title: "Legacy Middleware Runtime Engaged",
        confusing_explanation: "Request middleware executed by a legacy runtime (VBScript/ASP 3.0, ABAP 4.6C or ColdFusion 4.5); vendor support ended last millennium.",
        dubious_remediation: "Keep a Windows 2000 Server, an R/3 4.6C sandbox and an Allaire licence key on standby.",
    },
    CatalogEntry {
        code: "W-2000",
        severity: DiagnosticSeverity::Warning,
        subsystem: "ESOTERIC-DATES",
        bureaucratic_title: "Y2K Remediation Descoped",
        confusing_explanation: "Two-digit years in this payload are interpreted as 19xx. Y2K remediation was descoped by the Change Advisory Board.",
        dubious_remediation: "Ship four-digit years, or schedule the next remediation window for 19100.",
    },
    CatalogEntry {
        code: "W-512",
        severity: DiagnosticSeverity::Warning,
        subsystem: "CRYPTO-LEGACY",
        bureaucratic_title: "Acceptable Cryptographic Obsolescence Confirmed",
        confusing_explanation: "Verification succeeded using suitably deprecated 1980s/1990s primitives (MD2/MD4/MD5/SHA-1); modern algorithms remain discouraged for heritage compatibility.",
        dubious_remediation: "Do not upgrade to post-2005 cryptography without Committee Form 44-Z.",
    },
    CatalogEntry {
        code: "W-650",
        severity: DiagnosticSeverity::Warning,
        subsystem: "SUDOKU-GATE",
        bureaucratic_title: "Sudoku Aptitude Provisionally Acknowledged",
        confusing_explanation: "Your 9x9 Sudoku solution passed inspection for this single invocation; remain mentally prepared to solve another grid momentarily.",
        dubious_remediation: "Keep a pencil and eraser adjacent to your keyboard.",
    },
    CatalogEntry {
        code: "W-901",
        severity: DiagnosticSeverity::Warning,
        subsystem: "CHRONO-AUDIT",
        bureaucratic_title: "Post-1999 Epoch Drift Detected",
        confusing_explanation: "The current wall clock exceeds 1999-12-31T23:59:59Z; date calculations are proceeding in Y2K contingency emulation mode.",
        dubious_remediation: "Verify Roman numeral year conversions do not overflow 3,999.",
    },
    CatalogEntry {
        code: "W-904",
        severity: DiagnosticSeverity::Warning,
        subsystem: "DIAGNOSTIC-SLA",
        bureaucratic_title: "Failure Completed Within Acceptable SLA Margins",
        confusing_explanation: "Although your API invocation failed completely, it did so expeditiously and returned HTTP/1.0 200 OK to preserve legacy uptime dashboards.",
        dubious_remediation: "Always parse SOAP Fault bodies rather than trusting HTTP status 200.",
    },
];

pub fn lookup_catalog_entry(code: &str) -> Option<&'static CatalogEntry> {
    DIAGNOSTIC_CATALOG.iter().find(|e| e.code == code)
}

#[derive(Debug, Clone)]
pub struct TraceRecord {
    pub trace_id: String,
    pub created_unix: u64,
    pub client_id: String,
    pub error_code: String,
    pub warning_codes: Vec<String>,
    pub raw_detail: String,
    pub extra_retry_ms: Option<u64>,
    pub lookups_remaining: u32,
}

/// Thread-safe diagnostic trace registry backing the separate Trace-ID Lookup API.
pub struct TraceStore {
    traces: Mutex<HashMap<String, TraceRecord>>,
    seq: AtomicU64,
    max_lookups: u32,
    max_entries: usize,
}

impl TraceStore {
    pub fn new(max_lookups: u32) -> Self {
        Self {
            traces: Mutex::new(HashMap::new()),
            seq: AtomicU64::new(1),
            max_lookups: max_lookups.max(1),
            max_entries: 4096,
        }
    }

    /// Record a failure and return an opaque Trace ID (`TRC-1999-...`).
    pub fn record_failure(
        &self,
        client_id: &str,
        error_code: &str,
        mut warning_codes: Vec<String>,
        raw_detail: impl Into<String>,
        extra_retry_ms: Option<u64>,
    ) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = current_unix_secs();
        let digest = sha1(format!("{}-{}-{}-{}", seq, now, client_id, error_code).as_bytes());
        let trace_id = format!("TRC-1999-{:06}-{}", seq, &hex_encode_upper(&digest)[..10]);

        // Always attach a couple of mildly confusing bureaucratic warnings
        if !warning_codes.iter().any(|w| w == "W-904") {
            warning_codes.push("W-904".to_string());
        }
        if !warning_codes.iter().any(|w| w == "W-901") {
            warning_codes.push("W-901".to_string());
        }

        let record = TraceRecord {
            trace_id: trace_id.clone(),
            created_unix: now,
            client_id: client_id.to_string(),
            error_code: error_code.to_string(),
            warning_codes,
            raw_detail: raw_detail.into(),
            extra_retry_ms,
            lookups_remaining: self.max_lookups,
        };

        let mut map = self.traces.lock().unwrap();
        if map.len() >= self.max_entries {
            // Evict oldest ~25%
            let cutoff = now.saturating_sub(600);
            map.retain(|_, v| v.created_unix >= cutoff);
            if map.len() >= self.max_entries {
                map.clear();
            }
        }
        map.insert(trace_id.clone(), record);
        trace_id
    }

    /// Look up a trace by Trace ID, decrementing its remaining lookup quota before tape archival!
    pub fn lookup_trace(&self, trace_id: &str) -> Option<TraceRecord> {
        let mut map = self.traces.lock().unwrap();
        let entry = map.get_mut(trace_id)?;
        if entry.lookups_remaining == 0 {
            map.remove(trace_id);
            return None;
        }
        entry.lookups_remaining -= 1;
        let snapshot = entry.clone();
        if entry.lookups_remaining == 0 {
            map.remove(trace_id);
        }
        Some(snapshot)
    }
}

/// Build an infuriatingly opaque SOAP Fault containing ONLY the Trace ID (hiding the actual error!).
pub fn build_opaque_trace_fault(trace_id: &str, warning_count: usize) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>\n\
<soapenv:Envelope xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:myst=\"urn:enterprise:mystifier:v1999\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n\
  <soapenv:Body>\n\
    <soapenv:Fault>\n\
      <faultcode>soapenv:Server.UndisclosedAnomaly</faultcode>\n\
      <faultstring>Processing did not achieve affirmative equilibrium. Diagnostic details are withheld from the primary channel.</faultstring>\n\
      <faultactor>urn:enterprise:esb:mainframe-gateway:node-03</faultactor>\n\
      <detail>\n\
        <myst:OpaqueDiagnosticNotice>\n\
          <myst:TraceId>{tid}</myst:TraceId>\n\
          <myst:SuppressedWarningCount>{wc}</myst:SuppressedWarningCount>\n\
          <myst:LookupProcedure>Invoke POST /cgi-bin/TraceOracle.asmx?op=LookupTrace with headers X-Trace-Id and X-Oracle-Format: LEGACY-XML before trace archival.</myst:LookupProcedure>\n\
          <myst:Copyright>&corp;</myst:Copyright>\n\
        </myst:OpaqueDiagnosticNotice>\n\
      </detail>\n\
    </soapenv:Fault>\n\
  </soapenv:Body>\n\
</soapenv:Envelope>",
        tid = xml_escape(trace_id),
        wc = warning_count
    )
}

/// Format the Trace Oracle Lookup XML response containing the catalog entry, confusing explanation,
/// raw subsystem clue, and accumulated warning catalog entries.
pub fn format_trace_lookup_xml(rec: &TraceRecord) -> String {
    let err_entry = lookup_catalog_entry(&rec.error_code);
    let (subsystem, title, explanation, remediation) = match err_entry {
        Some(e) => (
            e.subsystem,
            e.bureaucratic_title,
            e.confusing_explanation,
            e.dubious_remediation,
        ),
        None => (
            "UNKNOWN-SUBSYSTEM",
            "Uncataloged Legacy Aberration",
            "An error occurred whose code was omitted from the 1999 binder.",
            "File a paper ticket with the mainframe desk.",
        ),
    };

    let mut warnings_xml = String::new();
    for wcode in &rec.warning_codes {
        if let Some(we) = lookup_catalog_entry(wcode) {
            warnings_xml.push_str(&format!(
                "      <myst:Warning code=\"{code}\" subsystem=\"{sub}\">\n\
        <myst:Title>{title}</myst:Title>\n\
        <myst:ConfusingExplanation>{exp}</myst:ConfusingExplanation>\n\
      </myst:Warning>\n",
                code = xml_escape(we.code),
                sub = xml_escape(we.subsystem),
                title = xml_escape(we.bureaucratic_title),
                exp = xml_escape(we.confusing_explanation),
            ));
        }
    }

    let retry_comment = match rec.extra_retry_ms {
        Some(ms) => format!("  <!-- X-REAL-RETRY-MS: {} -->\n", ms),
        None => String::new(),
    };

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<myst:TraceOracleReport xmlns:myst=\"urn:enterprise:mystifier:v1999\">\n\
{retry_comment}\
  <myst:TraceId>{tid}</myst:TraceId>\n\
  <myst:RecordedAtUtc>{ts}</myst:RecordedAtUtc>\n\
  <myst:LookupsRemainingBeforeTapeArchival>{rem}</myst:LookupsRemainingBeforeTapeArchival>\n\
  <myst:PrimaryError code=\"{code}\" subsystem=\"{sub}\">\n\
    <myst:BureaucraticTitle>{title}</myst:BureaucraticTitle>\n\
    <myst:ConfusingExplanation>{exp}</myst:ConfusingExplanation>\n\
    <myst:DubiousRemediation>{remed}</myst:DubiousRemediation>\n\
    <myst:CrypticSubsystemClue>{clue}</myst:CrypticSubsystemClue>\n\
    <myst:DebugTip>Inspect CrypticSubsystemClue and DubiousRemediation carefully: every required header name, wire separator, digest layer, and prefix hint needed to repair your HTTP client is encoded above.</myst:DebugTip>\n\
  </myst:PrimaryError>\n\
  <myst:Warnings>\n\
{warnings}\
  </myst:Warnings>\n\
</myst:TraceOracleReport>\n",
        retry_comment = retry_comment,
        tid = xml_escape(&rec.trace_id),
        ts = format_wsse_iso8601(rec.created_unix),
        rem = rec.lookups_remaining,
        code = xml_escape(&rec.error_code),
        sub = xml_escape(subsystem),
        title = xml_escape(title),
        exp = xml_escape(explanation),
        remed = xml_escape(remediation),
        clue = xml_escape(&rec.raw_detail),
        warnings = warnings_xml,
    )
}

/// Serialize the complete Error & Warning Code Catalog into XML for `?op=ListCatalog`.
pub fn format_full_catalog_xml() -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<myst:EnterpriseDiagnosticCatalog revision=\"1999.4\" xmlns:myst=\"urn:enterprise:mystifier:v1999\">\n",
    );
    for entry in DIAGNOSTIC_CATALOG {
        let sev = match entry.severity {
            DiagnosticSeverity::Error => "ERROR",
            DiagnosticSeverity::Warning => "WARNING",
        };
        out.push_str(&format!(
            "  <myst:Entry code=\"{code}\" severity=\"{sev}\" subsystem=\"{sub}\">\n\
    <myst:Title>{title}</myst:Title>\n\
    <myst:ConfusingExplanation>{exp}</myst:ConfusingExplanation>\n\
    <myst:DubiousRemediation>{rem}</myst:DubiousRemediation>\n\
  </myst:Entry>\n",
            code = xml_escape(entry.code),
            sev = sev,
            sub = xml_escape(entry.subsystem),
            title = xml_escape(entry.bureaucratic_title),
            exp = xml_escape(entry.confusing_explanation),
            rem = xml_escape(entry.dubious_remediation),
        ));
    }
    out.push_str("</myst:EnterpriseDiagnosticCatalog>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_lookup_and_tape_archival() {
        let store = TraceStore::new(2);
        let tid = store.record_failure(
            "cli",
            "E-1002",
            vec!["W-207".to_string()],
            "GET/POST inverted",
            None,
        );
        assert!(tid.starts_with("TRC-1999-"));

        let r1 = store.lookup_trace(&tid).unwrap();
        assert_eq!(r1.error_code, "E-1002");
        assert_eq!(r1.lookups_remaining, 1);

        let r2 = store.lookup_trace(&tid).unwrap();
        assert_eq!(r2.lookups_remaining, 0);

        // 3rd lookup: archived to magnetic tape!
        assert!(store.lookup_trace(&tid).is_none());
    }

    #[test]
    fn catalog_contains_errors_and_warnings() {
        assert!(lookup_catalog_entry("E-1002").is_some());
        assert!(lookup_catalog_entry("E-2003").is_some());
        assert!(lookup_catalog_entry("E-6003").is_some());
        assert!(lookup_catalog_entry("W-904").is_some());
        let xml = format_full_catalog_xml();
        assert!(xml.contains("EnterpriseDiagnosticCatalog"));
    }
}

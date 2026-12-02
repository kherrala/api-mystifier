//! # XMPP family bridge (`proto=xmpp`, catalog code E-4520)
//!
//! Renders a JSON payload as a complete, well-formed XMPP exchange transcript between the
//! gateway client and the enterprise service bus, and decodes such a transcript back into
//! the original JSON. The premise is a joke; the protocol work follows the specifications:
//!
//! * RFC 6120 (XMPP Core): stream headers, STARTTLS, SASL PLAIN, resource binding, stream
//!   restarts, and the §11.1 XML restrictions (no comments, PIs, DTDs or entity references
//!   other than the five predefined ones and character references).
//! * XEP-0114 (Jabber Component Protocol): `jabber:component:accept` streams and the
//!   SHA-1 `<handshake/>` (`transport=component`).
//! * XEP-0124 / XEP-0206 (BOSH, XMPP over BOSH): `transport=bosh`.
//! * XEP-0072 (SOAP over XMPP), XEP-0009 (Jabber-RPC), XEP-0047 (In-Band Bytestreams),
//!   XEP-0060 (Publish-Subscribe), XEP-0004 (Data Forms, carried by XEP-0050 Ad-Hoc
//!   Commands) and XEP-0335 (JSON Containers) for the payload flavors.
//!
//! All addresses use `example` domains; the SASL / component secret is the obviously fake
//! [`FAKE_SECRET`].
//!
//! ## Parties
//!
//! | role                          | address                                  |
//! |-------------------------------|------------------------------------------|
//! | XMPP server                   | `enterprise.example`                     |
//! | client (tcp, bosh)            | `mystifier@enterprise.example/gateway`   |
//! | component (transport=component) | `gateway.enterprise.example`, sending as `mystifier@gateway.enterprise.example/gateway` |
//! | service bus (all flavors)     | `esb.enterprise.example`                 |
//! | BOSH connection manager       | `POST /http-bind` on `bosh.enterprise.example` |
//!
//! The gateway (initiating entity) pushes the payload to the ESB, which acknowledges it.
//!
//! ## Transcript formats
//!
//! ### `transport=tcp` and `transport=component`
//!
//! The RFC 6120 §9 example notation: each entry starts at column 0 with `C: ` (sent by the
//! initiating entity) or `S: ` (sent by the server); continuation lines of the same entry
//! start with three spaces; entries are separated by one blank line. Stripping the
//! prefixes and concatenating the entries of one direction (joined with `\n`) yields that
//! direction's XML stream. Each stream (re)start is an entry beginning with the XML
//! declaration `<?xml version='1.0'?>` followed by the stream header; after a restart
//! (RFC 6120 §5.4.3.3 after TLS, §6.4.6 after SASL) the previous stream is abandoned
//! without a closing tag, as on the wire. The final stream in each direction is closed by
//! `</stream:stream>`. Text never contains raw line breaks (they are written as `&#xA;` /
//! `&#xD;`), so entry boundaries are unambiguous.
//!
//! `tcp`: stream → `<starttls/>` (required) → `<proceed/>` → restart → SASL PLAIN →
//! `<success/>` → restart → resource binding (`gateway`) → flavor stanzas → close.
//! The transcript shows the TLS-protected streams in clear, as RFC 6120 §9.1 does.
//!
//! `component`: XEP-0114 stream (no `version`, no features, as in XEP-0114 Examples 1–2) →
//! `<handshake>` = lowercase hex SHA-1(stream id ‖ secret) → empty `<handshake/>` →
//! flavor stanzas (all carrying `from` and `to`, XEP-0114 §3) → close.
//!
//! ```text
//! C: <?xml version='1.0'?>
//!    <stream:stream from='mystifier@enterprise.example' to='enterprise.example' version='1.0' xml:lang='en' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>
//!
//! S: <?xml version='1.0'?>
//!    <stream:stream from='enterprise.example' id='…' to='mystifier@enterprise.example' version='1.0' xml:lang='en' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>
//!
//! S: <stream:features>
//!      <starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'>
//!        <required/>
//!      </starttls>
//!    </stream:features>
//! …
//! C: </stream:stream>
//!
//! S: </stream:stream>
//! ```
//!
//! ### `transport=bosh`
//!
//! A sequence of HTTP/1.1 messages, alternating request (`POST /http-bind HTTP/1.1`) and
//! response (`HTTP/1.1 200 OK`), each with CRLF header lines, `Content-Type: text/xml;
//! charset=utf-8` and an exact `Content-Length` (UTF-8 bytes) that frames the `<body/>`
//! document. One extra CRLF follows every body (decode skips CR/LF before a start line,
//! as RFC 9112 §2.2 permits). The first request creates the session (XEP-0124 §7.1 /
//! XEP-0206 §5: `content`, `hold`, `rid`, `to`, `ver`, `wait`, `xml:lang`,
//! `xmpp:version`), the response carries `sid`, `wait`, `requests` … and the SASL stream
//! features; then SASL PLAIN, `xmpp:restart='true'` (XEP-0206 §5), resource binding, one
//! request/response pair per flavor exchange step, and `type='terminate'`. `rid`
//! increments by exactly one per request. Stanzas inside `<body/>` carry
//! `xmlns='jabber:client'` explicitly.
//!
//! ```text
//! POST /http-bind HTTP/1.1
//! Host: bosh.enterprise.example
//! Accept-Encoding: identity
//! Content-Type: text/xml; charset=utf-8
//! Content-Length: 290
//!
//! <body content='text/xml; charset=utf-8' from='mystifier@enterprise.example' hold='1' rid='…' to='enterprise.example' ver='1.6' wait='60' xml:lang='en' xmpp:version='1.0' xmlns='http://jabber.org/protocol/httpbind' xmlns:xmpp='urn:xmpp:xbosh'/>
//! HTTP/1.1 200 OK
//! …
//! ```
//!
//! ## Flavors
//!
//! * `soap` (default) — XEP-0072 §2.1: `<iq type='set'>` whose first-level child is a SOAP
//!   1.2 `env:Envelope`; the body holds `<m:SubmitPayload xmlns:m='urn:enterprise:mystifier:v1999'>`
//!   wrapping a XEP-0335 `<json xmlns='urn:xmpp:json:0'>` container with the payload as
//!   JSON text. The `iq type='result'` answers with `m:SubmitPayloadResponse` carrying
//!   `m:status` and `m:digest` (lowercase hex SHA-1 of the JSON text), which decode checks.
//! * `jabber-rpc` — XEP-0009: `<query xmlns='jabber:iq:rpc'><methodCall>` with
//!   `methodName` `mystifier.submitPayload` and one param; the result carries a
//!   `methodResponse` with `<string>ACCEPTED</string>`. JSON → XML-RPC mapping:
//!   object → `struct` (empty object → `<struct/>`, see Limitations), array →
//!   `array/data`, integer in i32 range → `int`, other integers → `double` written as an
//!   integer literal (the XEP-0009 schema types `double` as `xs:decimal`, which allows
//!   that and loses nothing), float → `double` with a decimal point, boolean → `boolean`
//!   `0`/`1`, string → `string` when it matches the schema's `ASCIIString`
//!   (`[ -~]`, tab, CR, LF), otherwise `base64` of its UTF-8 bytes, null → `<nil/>`
//!   (the widely deployed XML-RPC extension; neither XEP-0009 nor XML-RPC defines nil).
//! * `ibb` — XEP-0047: `open` (block-size 4096, the XEP §7 recommendation, `stanza='iq'`),
//!   `data` iqs with unwrapped RFC 4648 §4 base64 chunks of the JSON text and `seq` counting
//!   from 0 and wrapping after 65535, `close`; every iq is acknowledged by a result.
//! * `pubsub` — XEP-0060 §7.1: publish an item to node `urn:enterprise:mystifier:v1999`
//!   with a XEP-0335 JSON container as its payload; the result echoes the item id and the
//!   service sends the `pubsub#event` notification (with payload) to the subscriber.
//! * `forms` — XEP-0050 ad-hoc command `urn:enterprise:mystifier:v1999#ingest`: execute →
//!   the ESB answers with a `type='form'` carrying only the hidden `FORM_TYPE` (XEP-0004
//!   §3.4 lets a submission add fields not present in the empty form) → the client submits
//!   `<x xmlns='jabber:x:data' type='submit'>` → `status='completed'`. Mapping: object keys
//!   become dotted `var` paths; each path segment escapes `%` as `%25`, `.` as `%2E`, a
//!   leading `#` as `%23`, and the top-level key `FORM_TYPE` as `%46ORM_TYPE`; array
//!   elements that are not all scalars use index segments `#0`, `#1`, …; a non-object
//!   root uses the root segment `#`. Strings → `text-single` (`text-multi`, one `<value/>`
//!   per line, when they contain LF), booleans → `boolean` (`1`/`0`), numbers →
//!   `text-single`, null and empty nested objects → `text-single` without a value,
//!   arrays of scalars → `list-multi`.
//!
//! ## Type information lost in a round trip
//!
//! * soap, pubsub, ibb (JSON text via the crate's emitter): a float with an integral value
//!   (`1.0`) is printed as `1` and comes back as an integer; non-finite floats become null.
//! * jabber-rpc: non-finite floats become `<nil/>` → null; a float with an integral value
//!   keeps its `.0` and stays a float. Nothing else is lost.
//! * forms: numbers come back as strings (their JSON text), null and empty nested objects
//!   come back as `""` (XEP-0004 §3.3 does not distinguish an absent from an empty value),
//!   scalars inside `list-multi` come back as strings (`true`/`false`, `""` for null).
//!
//! ## Limitations
//!
//! * Characters that XML 1.0 cannot carry at all (U+0000–U+001F except TAB/LF/CR,
//!   U+FFFE, U+FFFF) are written as `\uXXXX` escapes inside JSON text and as `base64`
//!   strings in jabber-rpc; in jabber-rpc member names and in forms they are rejected
//!   with E-4520.
//! * XEP-0009's schema requires at least one `member` per `struct`; an empty object is
//!   still rendered as `<struct/>`, as common XML-RPC implementations do.
//! * XEP-0335 requires RFC 4627 JSON text (object or array at the root); scalar roots are
//!   emitted as RFC 8259 JSON text anyway.
//! * The fixed, deterministic identifiers (stream ids, `rid`, `sid`, iq ids) are derived
//!   from the SHA-1 of the payload; they are not random as XEP-0124 §14.1 asks.
//! * Payload JSON nesting is limited to [`MAX_JSON_DEPTH`], the JSON text to
//!   [`MAX_PAYLOAD_BYTES`], decode input to [`MAX_TRANSCRIPT_BYTES`] and XML nesting to
//!   [`MAX_XML_DEPTH`].

use crate::broken_json::{emit_standard_json, parse_standard_json, JsonValue};
use crate::crypto::{base64_decode, base64_encode, hex_encode, sha1};
use std::collections::HashSet;

/// Catalog code for every error raised by this module.
pub const ERROR_CODE: &str = "E-4520";
/// Maximum transcript size accepted by [`decode`].
pub const MAX_TRANSCRIPT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of the payload's JSON text accepted by [`encode`].
pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum nesting depth of the JSON payload (objects and arrays).
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum XML element nesting depth accepted by the parser.
pub const MAX_XML_DEPTH: usize = 128;
/// Maximum number of attributes on a single element.
const MAX_ATTRS: usize = 64;
/// The obviously fake shared secret used for SASL PLAIN and the XEP-0114 handshake.
pub const FAKE_SECRET: &str = "NOT-A-REAL-SECRET-1999";
/// XEP-0047 §7 recommended block size.
pub const IBB_BLOCK_SIZE: u16 = 4096;

const DOMAIN: &str = "enterprise.example";
const CLIENT_BARE: &str = "mystifier@enterprise.example";
const RESOURCE: &str = "gateway";
const COMPONENT_DOMAIN: &str = "gateway.enterprise.example";
const COMPONENT_JID: &str = "mystifier@gateway.enterprise.example/gateway";
const SERVICE: &str = "esb.enterprise.example";
const BOSH_HOST: &str = "bosh.enterprise.example";
const BOSH_PATH: &str = "/http-bind";
const SASL_USER: &str = "mystifier";
const APP_NS: &str = "urn:enterprise:mystifier:v1999";
const COMMAND_NODE: &str = "urn:enterprise:mystifier:v1999#ingest";
const RPC_METHOD: &str = "mystifier.submitPayload";

const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
const NS_STREAM: &str = "http://etherx.jabber.org/streams";
const NS_CLIENT: &str = "jabber:client";
const NS_COMPONENT: &str = "jabber:component:accept";
const NS_TLS: &str = "urn:ietf:params:xml:ns:xmpp-tls";
const NS_SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
const NS_BIND: &str = "urn:ietf:params:xml:ns:xmpp-bind";
const NS_HTTPBIND: &str = "http://jabber.org/protocol/httpbind";
const NS_XBOSH: &str = "urn:xmpp:xbosh";
const NS_SOAP_ENV: &str = "http://www.w3.org/2003/05/soap-envelope";
const SOAP_ROLE_NEXT: &str = "http://www.w3.org/2003/05/soap-envelope/role/next";
const NS_RPC: &str = "jabber:iq:rpc";
const NS_IBB: &str = "http://jabber.org/protocol/ibb";
const NS_PUBSUB: &str = "http://jabber.org/protocol/pubsub";
const NS_PUBSUB_EVENT: &str = "http://jabber.org/protocol/pubsub#event";
const NS_COMMANDS: &str = "http://jabber.org/protocol/commands";
const NS_XDATA: &str = "jabber:x:data";
const NS_JSON: &str = "urn:xmpp:json:0";

/// Result type of this module: errors carry [`ERROR_CODE`] and a specific message.
pub type XmppResult<T> = Result<T, (&'static str, String)>;

fn fail<T>(msg: impl Into<String>) -> XmppResult<T> {
    Err((ERROR_CODE, msg.into()))
}

// ============================================================================
// Public options
// ============================================================================

/// Payload flavor (`flavor=` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Flavor {
    /// XEP-0072 SOAP over XMPP (the default: maximum enterprise).
    #[default]
    Soap,
    /// XEP-0009 Jabber-RPC (XML-RPC over XMPP).
    JabberRpc,
    /// XEP-0047 In-Band Bytestreams.
    Ibb,
    /// XEP-0060 Publish-Subscribe.
    Pubsub,
    /// XEP-0004 Data Forms (submitted through a XEP-0050 ad-hoc command).
    Forms,
}

impl Flavor {
    /// All flavors, in documentation order.
    pub const ALL: [Flavor; 5] = [
        Flavor::Soap,
        Flavor::JabberRpc,
        Flavor::Ibb,
        Flavor::Pubsub,
        Flavor::Forms,
    ];

    /// Parse a `flavor=` value (case-insensitive; a few XEP-number aliases accepted).
    pub fn from_param(s: &str) -> XmppResult<Flavor> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "soap" | "xep-0072" => Ok(Flavor::Soap),
            "jabber-rpc" | "rpc" | "xml-rpc" | "xmlrpc" | "xep-0009" => Ok(Flavor::JabberRpc),
            "ibb" | "xep-0047" => Ok(Flavor::Ibb),
            "pubsub" | "xep-0060" => Ok(Flavor::Pubsub),
            "forms" | "x-data" | "xep-0004" => Ok(Flavor::Forms),
            other => fail(format!(
                "unknown XMPP flavor '{}' (expected soap, jabber-rpc, ibb, pubsub or forms)",
                other
            )),
        }
    }

    /// Canonical parameter value.
    pub fn as_str(self) -> &'static str {
        match self {
            Flavor::Soap => "soap",
            Flavor::JabberRpc => "jabber-rpc",
            Flavor::Ibb => "ibb",
            Flavor::Pubsub => "pubsub",
            Flavor::Forms => "forms",
        }
    }
}

/// Transport (`transport=` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    /// RFC 6120 client-to-server TCP stream (STARTTLS, SASL PLAIN, bind).
    #[default]
    Tcp,
    /// XEP-0124 / XEP-0206 BOSH over HTTP/1.1.
    Bosh,
    /// XEP-0114 external component stream (`jabber:component:accept`).
    Component,
}

impl Transport {
    /// All transports.
    pub const ALL: [Transport; 3] = [Transport::Tcp, Transport::Bosh, Transport::Component];

    /// Parse a `transport=` value (case-insensitive).
    pub fn from_param(s: &str) -> XmppResult<Transport> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" | "rfc6120" => Ok(Transport::Tcp),
            "bosh" | "http-bind" | "xep-0124" | "xep-0206" => Ok(Transport::Bosh),
            "component" | "xep-0114" => Ok(Transport::Component),
            other => fail(format!(
                "unknown XMPP transport '{}' (expected tcp, bosh or component)",
                other
            )),
        }
    }

    /// Canonical parameter value.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Bosh => "bosh",
            Transport::Component => "component",
        }
    }
}

/// Result of [`decode_detailed`].
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    /// The recovered payload.
    pub value: JsonValue,
    /// Detected flavor.
    pub flavor: Flavor,
    /// Detected transport.
    pub transport: Transport,
}

/// XEP-0114 §3 handshake: lowercase hex SHA-1 of the stream id concatenated with the secret.
pub fn component_handshake(stream_id: &str, secret: &str) -> String {
    let mut buf = Vec::with_capacity(stream_id.len() + secret.len());
    buf.extend_from_slice(stream_id.as_bytes());
    buf.extend_from_slice(secret.as_bytes());
    hex_encode(&sha1(&buf))
}

// ============================================================================
// XML character classes and escaping
// ============================================================================

/// XML 1.0 `Char` production.
fn is_xml_char(c: char) -> bool {
    matches!(c as u32,
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF)
}

fn is_name_start_char(c: char) -> bool {
    matches!(c as u32,
        0x3A | 0x41..=0x5A | 0x5F | 0x61..=0x7A | 0xC0..=0xD6 | 0xD8..=0xF6 | 0xF8..=0x2FF
        | 0x370..=0x37D | 0x37F..=0x1FFF | 0x200C..=0x200D | 0x2070..=0x218F
        | 0x2C00..=0x2FEF | 0x3001..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFFD
        | 0x10000..=0xEFFFF)
}

fn is_name_char(c: char) -> bool {
    is_name_start_char(c)
        || matches!(c as u32, 0x2D | 0x2E | 0x30..=0x39 | 0xB7 | 0x300..=0x36F | 0x203F..=0x2040)
}

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn check_xml_text(s: &str, what: &str) -> XmppResult<()> {
    match s.chars().find(|&c| !is_xml_char(c)) {
        None => Ok(()),
        Some(c) => fail(format!(
            "{} contains U+{:04X}, which XML 1.0 cannot represent",
            what, c as u32
        )),
    }
}

/// Escape character data. Line breaks become character references so that no raw line
/// break ever appears inside text (transcript framing) and CR survives end-of-line
/// normalisation.
fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
}

/// Escape an attribute value for single-quote delimiting. TAB/LF/CR become character
/// references because attribute-value normalisation would turn them into spaces.
fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
}

/// JSON text that is safe to embed as XML character data: characters XML cannot carry
/// can only occur inside JSON string literals, where `\uXXXX` is an exact equivalent.
fn xml_safe_json(val: &JsonValue) -> String {
    let raw = emit_standard_json(val);
    if raw.chars().all(is_xml_char) {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + 16);
    for c in raw.chars() {
        if is_xml_char(c) {
            out.push(c);
        } else {
            // Only BMP code points are excluded from Char, so one escape suffices.
            out.push_str(&format!("\\u{:04x}", c as u32));
        }
    }
    out
}

// ============================================================================
// XML writer
// ============================================================================

/// An element under construction (qualified names, attributes in document order).
#[derive(Debug, Clone)]
struct El {
    name: &'static str,
    attrs: Vec<(&'static str, String)>,
    kids: Vec<Kid>,
}

#[derive(Debug, Clone)]
enum Kid {
    El(El),
    Text(String),
}

impl El {
    fn new(name: &'static str) -> El {
        El {
            name,
            attrs: Vec::new(),
            kids: Vec::new(),
        }
    }

    fn attr(mut self, name: &'static str, value: impl Into<String>) -> El {
        self.attrs.push((name, value.into()));
        self
    }

    fn child(mut self, el: El) -> El {
        self.kids.push(Kid::El(el));
        self
    }

    fn children(mut self, els: impl IntoIterator<Item = El>) -> El {
        self.kids.extend(els.into_iter().map(Kid::El));
        self
    }

    fn text(mut self, t: impl Into<String>) -> El {
        self.kids.push(Kid::Text(t.into()));
        self
    }

    /// Insert an attribute at the end unless it is already present.
    fn with_attr_if_missing(mut self, name: &'static str, value: &str) -> El {
        if !self.attrs.iter().any(|(n, _)| *n == name) {
            self.attrs.push((name, value.to_string()));
        }
        self
    }

    fn render_open(&self, out: &mut String, self_close: bool) {
        out.push('<');
        out.push_str(self.name);
        for (n, v) in &self.attrs {
            out.push(' ');
            out.push_str(n);
            out.push_str("='");
            escape_attr(v, out);
            out.push('\'');
        }
        out.push_str(if self_close { "/>" } else { ">" });
    }

    /// Pretty-print: element-only content is indented; an element that has any text child
    /// is written on one line with no added whitespace.
    fn render(&self, out: &mut String, indent: &str, level: usize) {
        if self.kids.is_empty() {
            self.render_open(out, true);
            return;
        }
        self.render_open(out, false);
        let mixed = self.kids.iter().any(|k| matches!(k, Kid::Text(_)));
        for kid in &self.kids {
            match kid {
                Kid::Text(t) => escape_text(t, out),
                Kid::El(e) => {
                    if !mixed {
                        newline(out, indent, level + 1);
                    }
                    e.render(out, indent, if mixed { level } else { level + 1 });
                }
            }
        }
        if !mixed {
            newline(out, indent, level);
        }
        out.push_str("</");
        out.push_str(self.name);
        out.push('>');
    }

    fn to_string_with(&self, indent: &str) -> String {
        let mut s = String::new();
        self.render(&mut s, indent, 0);
        s
    }
}

fn newline(out: &mut String, indent: &str, level: usize) {
    out.push('\n');
    out.push_str(indent);
    for _ in 0..level {
        out.push_str("  ");
    }
}

// ============================================================================
// XML parser: a small, namespace-aware, non-recursive parser for the restricted XML
// that RFC 6120 §11.1 allows (no comments, PIs, DTDs or non-predefined entities).
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
struct Attr {
    ns: String,
    local: String,
    value: String,
}

#[derive(Debug, Clone, PartialEq)]
enum Node {
    El(Element),
    Text(String),
}

/// A parsed element with resolved namespace names.
#[derive(Debug, Clone, PartialEq)]
struct Element {
    ns: String,
    local: String,
    /// Qualified name as written (for error messages).
    qname: String,
    attrs: Vec<Attr>,
    /// Namespace declarations made on this element: (prefix, uri); prefix "" is default.
    decls: Vec<(String, String)>,
    children: Vec<Node>,
    /// Byte offset of the start tag's `<`.
    offset: usize,
}

impl Element {
    fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    fn attr(&self, local: &str) -> Option<&str> {
        self.attr_ns("", local)
    }

    fn attr_ns(&self, ns: &str, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.ns == ns && a.local == local)
            .map(|a| a.value.as_str())
    }

    fn req_attr(&self, local: &str) -> XmppResult<&str> {
        match self.attr(local) {
            Some(v) => Ok(v),
            None => fail(format!("<{}/> lacks the '{}' attribute", self.qname, local)),
        }
    }

    fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::El(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// Character data of a leaf element; element children are an error.
    fn leaf_text(&self) -> XmppResult<String> {
        let mut s = String::new();
        for n in &self.children {
            match n {
                Node::Text(t) => s.push_str(t),
                Node::El(e) => {
                    return fail(format!(
                        "unexpected element <{}/> inside <{}/>",
                        e.qname, self.qname
                    ))
                }
            }
        }
        Ok(s)
    }

    /// Element-only content: whitespace text is ignored, anything else is an error.
    fn element_only(&self) -> XmppResult<Vec<&Element>> {
        for n in &self.children {
            if let Node::Text(t) = n {
                if !t.chars().all(is_xml_space) {
                    return fail(format!(
                        "unexpected character data inside <{}/>",
                        self.qname
                    ));
                }
            }
        }
        Ok(self.elements().collect())
    }

    /// Exactly one child element (element-only content).
    fn only_child(&self) -> XmppResult<&Element> {
        let kids = self.element_only()?;
        match kids.as_slice() {
            [one] => Ok(one),
            _ => fail(format!(
                "<{}/> must contain exactly one child element, found {}",
                self.qname,
                kids.len()
            )),
        }
    }

    fn expect_empty(&self) -> XmppResult<()> {
        if self.element_only()?.is_empty() {
            Ok(())
        } else {
            fail(format!("<{}/> must be empty", self.qname))
        }
    }

    fn declares(&self, prefix: &str, uri: &str) -> bool {
        self.decls.iter().any(|(p, u)| p == prefix && u == uri)
    }
}

fn expect_el(el: &Element, ns: &str, local: &str) -> XmppResult<()> {
    if el.is(ns, local) {
        Ok(())
    } else {
        fail(format!(
            "unexpected element <{}/> (namespace '{}'), expected <{}/> in '{}'",
            el.qname, el.ns, local, ns
        ))
    }
}

#[derive(Debug)]
struct XmlDoc {
    root: Element,
    /// Offset of the root end tag (`None` when the root was left open).
    closed_at: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
struct XmlError {
    offset: usize,
    msg: String,
}

fn xml_err<T>(offset: usize, msg: impl Into<String>) -> Result<T, XmlError> {
    Err(XmlError {
        offset,
        msg: msg.into(),
    })
}

struct Frame {
    el: Element,
    ns_mark: usize,
}

struct XmlParser<'a> {
    s: &'a str,
    pos: usize,
    bindings: Vec<(String, String)>,
}

/// Parse one XML document. With `allow_unclosed_root`, end of input while only the root
/// element is open is accepted (an XMPP stream that was restarted rather than closed).
fn parse_xml(s: &str, allow_unclosed_root: bool) -> Result<XmlDoc, XmlError> {
    let mut p = XmlParser {
        s,
        pos: 0,
        bindings: Vec::new(),
    };
    p.document(allow_unclosed_root)
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        self.s.get(self.pos..).unwrap_or("")
    }

    fn starts(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if is_xml_space(c) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.pos > start
    }

    fn expect(&mut self, pat: &str) -> Result<(), XmlError> {
        if self.starts(pat) {
            self.pos += pat.len();
            Ok(())
        } else {
            xml_err(self.pos, format!("expected '{}'", pat))
        }
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let start = self.pos;
        match self.peek() {
            Some(c) if is_name_start_char(c) => self.pos += c.len_utf8(),
            Some(c) => return xml_err(start, format!("invalid name start character {:?}", c)),
            None => return xml_err(start, "unexpected end of input, expected a name"),
        }
        while let Some(c) = self.peek() {
            if is_name_char(c) {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        Ok(self.s.get(start..self.pos).unwrap_or(""))
    }

    fn reject_markup(&self) -> Result<(), XmlError> {
        if self.starts("<!--") {
            return xml_err(self.pos, "comments are prohibited in XMPP (RFC 6120 §11.1)");
        }
        if self.starts("<!DOCTYPE") || self.starts("<!doctype") {
            return xml_err(self.pos, "DTDs are prohibited in XMPP (RFC 6120 §11.1)");
        }
        if self.starts("<?") {
            return xml_err(
                self.pos,
                "processing instructions are prohibited in XMPP (RFC 6120 §11.1)",
            );
        }
        if self.starts("<!") && !self.starts("<![CDATA[") {
            return xml_err(self.pos, "markup declarations are prohibited in XMPP");
        }
        Ok(())
    }

    fn document(&mut self, allow_unclosed_root: bool) -> Result<XmlDoc, XmlError> {
        if self.starts("\u{FEFF}") {
            self.pos += 3;
        }
        if self.starts("<?xml") {
            let after = self.rest().as_bytes().get(5).copied();
            if matches!(after, Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.xml_decl()?;
            }
        }
        self.skip_ws();
        if self.pos >= self.s.len() {
            return xml_err(self.pos, "no root element");
        }
        self.reject_markup()?;
        if !self.starts("<") || self.starts("<!") || self.starts("</") {
            return xml_err(self.pos, "content before the root element");
        }
        let mut stack: Vec<Frame> = Vec::new();
        loop {
            if self.pos >= self.s.len() {
                if allow_unclosed_root && stack.len() == 1 {
                    if let Some(f) = stack.pop() {
                        return Ok(XmlDoc {
                            root: f.el,
                            closed_at: None,
                        });
                    }
                }
                let open = stack.last().map(|f| f.el.qname.clone()).unwrap_or_default();
                return xml_err(
                    self.pos,
                    format!("unexpected end of input inside <{}> (truncated)", open),
                );
            }
            if self.starts("</") {
                let at = self.pos;
                self.pos += 2;
                let name = self.name()?;
                self.skip_ws();
                self.expect(">")?;
                let frame = match stack.pop() {
                    Some(f) => f,
                    None => return xml_err(at, "end tag without start tag"),
                };
                if frame.el.qname != name {
                    return xml_err(
                        at,
                        format!(
                            "end tag </{}> does not match start tag <{}>",
                            name, frame.el.qname
                        ),
                    );
                }
                self.bindings.truncate(frame.ns_mark);
                match stack.last_mut() {
                    Some(parent) => parent.el.children.push(Node::El(frame.el)),
                    None => {
                        self.epilogue()?;
                        return Ok(XmlDoc {
                            root: frame.el,
                            closed_at: Some(at),
                        });
                    }
                }
            } else if self.starts("<![CDATA[") {
                let at = self.pos;
                self.pos += 9;
                let end = match self.rest().find("]]>") {
                    Some(e) => e,
                    None => return xml_err(at, "unterminated CDATA section"),
                };
                let raw = self.rest().get(..end).unwrap_or("");
                let mut text = String::with_capacity(raw.len());
                let mut chars = raw.chars().peekable();
                while let Some(c) = chars.next() {
                    if !is_xml_char(c) {
                        return xml_err(at, format!("invalid character U+{:04X}", c as u32));
                    }
                    if c == '\r' {
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        text.push('\n');
                    } else {
                        text.push(c);
                    }
                }
                self.pos += end + 3;
                match stack.last_mut() {
                    Some(f) => push_text(&mut f.el, text),
                    None => return xml_err(at, "character data outside the root element"),
                }
            } else if self.starts("<") {
                self.reject_markup()?;
                if stack.len() >= MAX_XML_DEPTH {
                    return xml_err(
                        self.pos,
                        format!("element nesting exceeds {} levels", MAX_XML_DEPTH),
                    );
                }
                let (el, ns_mark, empty) = self.start_tag()?;
                if empty {
                    self.bindings.truncate(ns_mark);
                    match stack.last_mut() {
                        Some(parent) => parent.el.children.push(Node::El(el)),
                        None => {
                            let at = el.offset;
                            self.epilogue()?;
                            return Ok(XmlDoc {
                                root: el,
                                closed_at: Some(at),
                            });
                        }
                    }
                } else {
                    stack.push(Frame { el, ns_mark });
                }
            } else {
                let at = self.pos;
                let text = self.char_data()?;
                match stack.last_mut() {
                    Some(f) => push_text(&mut f.el, text),
                    None => return xml_err(at, "character data outside the root element"),
                }
            }
        }
    }

    fn epilogue(&mut self) -> Result<(), XmlError> {
        self.skip_ws();
        if self.pos < self.s.len() {
            self.reject_markup()?;
            return xml_err(self.pos, "content after the root element");
        }
        Ok(())
    }

    fn xml_decl(&mut self) -> Result<(), XmlError> {
        let at = self.pos;
        self.pos += 5;
        let mut idx = 0;
        loop {
            let had_ws = self.skip_ws();
            if self.starts("?>") {
                self.pos += 2;
                break;
            }
            if !had_ws {
                return xml_err(self.pos, "malformed XML declaration");
            }
            let name = self.name()?;
            self.skip_ws();
            self.expect("=")?;
            self.skip_ws();
            let q = match self.bump() {
                Some(q @ ('\'' | '"')) => q,
                _ => return xml_err(self.pos, "expected quoted value in XML declaration"),
            };
            let rest = self.rest();
            let end = match rest.find(q) {
                Some(e) => e,
                None => return xml_err(at, "unterminated XML declaration"),
            };
            let value = rest.get(..end).unwrap_or("");
            self.pos += end + 1;
            match (idx, name) {
                (0, "version") => {
                    if value != "1.0" {
                        return xml_err(at, format!("unsupported XML version '{}'", value));
                    }
                }
                (1, "encoding") => {
                    if !value.eq_ignore_ascii_case("UTF-8") {
                        return xml_err(at, format!("unsupported encoding '{}'", value));
                    }
                }
                (i, "standalone") if i > 0 => {
                    return xml_err(
                        at,
                        "standalone document declaration is prohibited (RFC 6120 §11.5)",
                    )
                }
                _ => return xml_err(at, format!("unexpected '{}' in XML declaration", name)),
            }
            idx += 1;
        }
        if idx == 0 {
            return xml_err(at, "XML declaration lacks version");
        }
        Ok(())
    }

    fn reference(&mut self) -> Result<char, XmlError> {
        let at = self.pos;
        self.pos += 1; // '&'
        let rest = self.rest();
        let end = match rest.find(';') {
            Some(e) if e <= 12 => e,
            _ => return xml_err(at, "unterminated or overlong reference"),
        };
        let body = rest.get(..end).unwrap_or("");
        self.pos += end + 1;
        let c = match body {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let code = if let Some(hex) = body.strip_prefix("#x") {
                    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return xml_err(at, "malformed character reference");
                    }
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = body.strip_prefix('#') {
                    if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                        return xml_err(at, "malformed character reference");
                    }
                    dec.parse::<u32>().ok()
                } else {
                    return xml_err(
                        at,
                        format!(
                            "entity reference '&{};' is prohibited (RFC 6120 §11.1)",
                            body
                        ),
                    );
                };
                match code.and_then(char::from_u32) {
                    Some(c) if is_xml_char(c) => c,
                    _ => return xml_err(at, "character reference to an invalid character"),
                }
            }
        };
        Ok(c)
    }

    fn char_data(&mut self) -> Result<String, XmlError> {
        let mut text = String::new();
        while let Some(c) = self.peek() {
            match c {
                '<' => break,
                '&' => {
                    let r = self.reference()?;
                    text.push(r);
                }
                '\r' => {
                    self.pos += 1;
                    if self.peek() == Some('\n') {
                        self.pos += 1;
                    }
                    text.push('\n');
                }
                ']' if self.starts("]]>") => {
                    return xml_err(self.pos, "']]>' is not allowed in character data")
                }
                c if !is_xml_char(c) => {
                    return xml_err(self.pos, format!("invalid character U+{:04X}", c as u32))
                }
                c => {
                    self.pos += c.len_utf8();
                    text.push(c);
                }
            }
        }
        Ok(text)
    }

    fn attr_value(&mut self) -> Result<String, XmlError> {
        let q = match self.bump() {
            Some(q @ ('\'' | '"')) => q,
            _ => return xml_err(self.pos, "expected quoted attribute value"),
        };
        let mut v = String::new();
        loop {
            match self.peek() {
                None => return xml_err(self.pos, "unterminated attribute value"),
                Some(c) if c == q => {
                    self.pos += 1;
                    return Ok(v);
                }
                Some('<') => return xml_err(self.pos, "'<' in attribute value"),
                Some('&') => {
                    let r = self.reference()?;
                    v.push(r);
                }
                Some('\r') => {
                    self.pos += 1;
                    if self.peek() == Some('\n') {
                        self.pos += 1;
                    }
                    v.push(' ');
                }
                Some('\n' | '\t') => {
                    self.pos += 1;
                    v.push(' ');
                }
                Some(c) if !is_xml_char(c) => {
                    return xml_err(self.pos, format!("invalid character U+{:04X}", c as u32))
                }
                Some(c) => {
                    self.pos += c.len_utf8();
                    v.push(c);
                }
            }
        }
    }

    fn lookup(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(NS_XML);
        }
        self.bindings
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, u)| u.as_str())
    }

    /// Parse a start tag at `<`; returns (element, binding mark, is-empty-element).
    fn start_tag(&mut self) -> Result<(Element, usize, bool), XmlError> {
        let at = self.pos;
        self.pos += 1;
        let qname = self.name()?;
        let (prefix, local) = match split_qname(qname) {
            Some(x) => x,
            None => return xml_err(at, format!("'{}' is not a valid qualified name", qname)),
        };
        let mut raw: Vec<(&'a str, String)> = Vec::new();
        let empty;
        loop {
            let had_ws = self.skip_ws();
            if self.starts("/>") {
                self.pos += 2;
                empty = true;
                break;
            }
            if self.starts(">") {
                self.pos += 1;
                empty = false;
                break;
            }
            if self.pos >= self.s.len() {
                return xml_err(
                    self.pos,
                    format!("unexpected end of input in <{}> (truncated)", qname),
                );
            }
            if !had_ws {
                return xml_err(self.pos, "expected whitespace between attributes");
            }
            let an = self.name()?;
            self.skip_ws();
            self.expect("=")?;
            self.skip_ws();
            let av = self.attr_value()?;
            if raw.iter().any(|(n, _)| *n == an) {
                return xml_err(at, format!("duplicate attribute '{}'", an));
            }
            if raw.len() >= MAX_ATTRS {
                return xml_err(at, "too many attributes");
            }
            raw.push((an, av));
        }
        let ns_mark = self.bindings.len();
        let mut decls = Vec::new();
        for (n, v) in &raw {
            let p = if *n == "xmlns" {
                ""
            } else if let Some(p) = n.strip_prefix("xmlns:") {
                p
            } else {
                continue;
            };
            if split_qname(n).is_none() {
                return xml_err(at, format!("invalid namespace declaration '{}'", n));
            }
            if p == "xmlns" || v == "http://www.w3.org/2000/xmlns/" {
                return xml_err(at, "the xmlns prefix and namespace are reserved");
            }
            if (p == "xml") != (v == NS_XML) {
                return xml_err(at, "the xml prefix and namespace are reserved");
            }
            if !p.is_empty() && v.is_empty() {
                return xml_err(at, format!("prefix '{}' bound to an empty URI", p));
            }
            decls.push((p.to_string(), v.clone()));
            self.bindings.push((p.to_string(), v.clone()));
        }
        let ns = match self.lookup(prefix) {
            Some(u) => u.to_string(),
            None if prefix.is_empty() => String::new(),
            None => return xml_err(at, format!("unbound namespace prefix '{}'", prefix)),
        };
        let mut attrs: Vec<Attr> = Vec::new();
        for (n, v) in raw {
            if n == "xmlns" || n.starts_with("xmlns:") {
                continue;
            }
            let (ap, al) = match split_qname(n) {
                Some(x) => x,
                None => return xml_err(at, format!("'{}' is not a valid attribute name", n)),
            };
            let ans = if ap.is_empty() {
                String::new()
            } else {
                match self.lookup(ap) {
                    Some(u) => u.to_string(),
                    None => return xml_err(at, format!("unbound namespace prefix '{}'", ap)),
                }
            };
            if attrs.iter().any(|a| a.ns == ans && a.local == al) {
                return xml_err(at, format!("duplicate expanded attribute name '{}'", n));
            }
            attrs.push(Attr {
                ns: ans,
                local: al.to_string(),
                value: v,
            });
        }
        Ok((
            Element {
                ns,
                local: local.to_string(),
                qname: qname.to_string(),
                attrs,
                decls,
                children: Vec::new(),
                offset: at,
            },
            ns_mark,
            empty,
        ))
    }
}

fn push_text(el: &mut Element, text: String) {
    if text.is_empty() {
        return;
    }
    if let Some(Node::Text(t)) = el.children.last_mut() {
        t.push_str(&text);
    } else {
        el.children.push(Node::Text(text));
    }
}

/// Namespaces in XML QName: optional NCName prefix and at most one colon.
fn split_qname(q: &str) -> Option<(&str, &str)> {
    let mut parts = q.split(':');
    let a = parts.next()?;
    match (parts.next(), parts.next()) {
        (None, _) => (!a.is_empty()).then_some(("", a)),
        (Some(b), None) => {
            let ok = !a.is_empty() && b.chars().next().is_some_and(is_name_start_char);
            ok.then_some((a, b))
        }
        _ => None,
    }
}

fn parse_xml_checked(s: &str, allow_unclosed_root: bool, what: &str) -> XmppResult<XmlDoc> {
    parse_xml(s, allow_unclosed_root).map_err(|e| {
        (
            ERROR_CODE,
            format!(
                "{} is not well-formed at offset {}: {}",
                what, e.offset, e.msg
            ),
        )
    })
}

/// Parse a standalone XML fragment (a single element) — used for spec examples in tests
/// and for BOSH bodies.
fn parse_element(s: &str, what: &str) -> XmppResult<Element> {
    Ok(parse_xml_checked(s, false, what)?.root)
}

// ============================================================================
// Encoding: flavor stanzas
// ============================================================================

/// Deterministic identifiers derived from the payload digest.
struct Ids {
    seed: [u8; 20],
}

impl Ids {
    fn digest(&self, label: &str) -> [u8; 20] {
        let mut buf = self.seed.to_vec();
        buf.extend_from_slice(label.as_bytes());
        sha1(&buf)
    }

    fn hex(&self, label: &str, len: usize) -> String {
        let h = hex_encode(&self.digest(label));
        h.get(..len.min(h.len())).unwrap_or("").to_string()
    }

    /// RFC 6120 §9 style stream id: base64 of a 160-bit value.
    fn stream_id(&self, label: &str) -> String {
        base64_encode(&self.digest(label))
    }

    fn uuid(&self, label: &str) -> String {
        let mut b = self.digest(label);
        b[6] = (b[6] & 0x0F) | 0x50;
        b[8] = (b[8] & 0x3F) | 0x80;
        let h = hex_encode(&b[..16]);
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    fn rid(&self) -> u64 {
        let d = self.digest("rid");
        let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as u64;
        // Large, positive, with ample headroom below 2^53 - 1 (XEP-0124 §14.1).
        1_000_000_000 + n % 1_000_000_000
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Client,
    Component,
}

struct Ctx {
    ids: Ids,
    mode: Mode,
}

impl Ctx {
    fn client_jid(&self) -> String {
        match self.mode {
            Mode::Client => format!("{}/{}", CLIENT_BARE, RESOURCE),
            Mode::Component => COMPONENT_JID.to_string(),
        }
    }

    /// iq sent by the gateway to the ESB.
    fn c_iq(&self, id: &str, payload: El) -> El {
        let mut iq = El::new("iq");
        if self.mode == Mode::Component {
            // XEP-0114 §3: stanzas from a component MUST carry 'from' and 'to'.
            iq = iq.attr("from", self.client_jid());
        }
        iq.attr("id", id)
            .attr("to", SERVICE)
            .attr("type", "set")
            .child(payload)
    }

    /// iq result delivered from the ESB to the gateway.
    fn s_result(&self, id: &str, payload: Option<El>) -> El {
        let iq = El::new("iq")
            .attr("from", SERVICE)
            .attr("id", id)
            .attr("to", self.client_jid())
            .attr("type", "result");
        match payload {
            Some(p) => iq.child(p),
            None => iq,
        }
    }
}

fn bare_jid(jid: &str) -> &str {
    jid.split('/').next().unwrap_or(jid)
}

struct Step {
    client: Vec<El>,
    server: Vec<El>,
}

fn json_container(json: &str) -> El {
    El::new("json").attr("xmlns", NS_JSON).text(json)
}

fn soap_steps(val: &JsonValue, ctx: &Ctx) -> Vec<Step> {
    let json = xml_safe_json(val);
    let digest = hex_encode(&sha1(json.as_bytes()));
    let id = format!("soap-{}", ctx.ids.hex("soap", 8));
    let request = El::new("env:Envelope")
        .attr("xmlns:env", NS_SOAP_ENV)
        .child(
            El::new("env:Header").child(
                El::new("m:transaction")
                    .attr("xmlns:m", APP_NS)
                    .attr("env:role", SOAP_ROLE_NEXT)
                    .attr("env:mustUnderstand", "true")
                    .child(
                        El::new("m:reference").text(format!("uuid:{}", ctx.ids.uuid("soap-ref"))),
                    ),
            ),
        )
        .child(
            El::new("env:Body").child(
                El::new("m:SubmitPayload")
                    .attr("xmlns:m", APP_NS)
                    .child(json_container(&json)),
            ),
        );
    let response = El::new("env:Envelope")
        .attr("xmlns:env", NS_SOAP_ENV)
        .child(
            El::new("env:Body").child(
                El::new("m:SubmitPayloadResponse")
                    .attr("xmlns:m", APP_NS)
                    .child(El::new("m:status").text("ACCEPTED"))
                    .child(El::new("m:digest").attr("algorithm", "sha1").text(digest)),
            ),
        );
    vec![Step {
        client: vec![ctx.c_iq(&id, request)],
        server: vec![ctx.s_result(&id, Some(response))],
    }]
}

/// XEP-0009 schema `ASCIIString`: `([ -~]|\n|\r|\t)*`.
fn is_ascii_string(s: &str) -> bool {
    s.chars()
        .all(|c| matches!(c, ' '..='~' | '\n' | '\r' | '\t'))
}

fn format_decimal_double(f: f64) -> String {
    // Rust's Display for f64 never uses exponent notation and round-trips exactly.
    let mut s = format!("{}", f);
    if !s.contains('.') {
        s.push_str(".0");
    }
    s
}

fn rpc_value(v: &JsonValue) -> XmppResult<El> {
    let inner = match v {
        JsonValue::Null => El::new("nil"),
        JsonValue::Bool(b) => El::new("boolean").text(if *b { "1" } else { "0" }),
        JsonValue::Int(n) => {
            if i32::try_from(*n).is_ok() {
                El::new("int").text(n.to_string())
            } else {
                // xs:decimal lexical form without a fraction: exact.
                El::new("double").text(n.to_string())
            }
        }
        JsonValue::Float(f) => {
            if f.is_finite() {
                El::new("double").text(format_decimal_double(*f))
            } else {
                El::new("nil")
            }
        }
        JsonValue::String(s) => {
            if is_ascii_string(s) {
                El::new("string").text(s.clone())
            } else {
                El::new("base64").text(base64_encode(s.as_bytes()))
            }
        }
        JsonValue::Array(items) => {
            let mut data = El::new("data");
            for it in items {
                data = data.child(rpc_value(it)?);
            }
            El::new("array").child(data)
        }
        JsonValue::Object(members) => {
            let mut st = El::new("struct");
            for (k, val) in members {
                check_xml_text(k, "jabber-rpc struct member name")?;
                st = st.child(
                    El::new("member")
                        .child(El::new("name").text(k.clone()))
                        .child(rpc_value(val)?),
                );
            }
            st
        }
    };
    Ok(El::new("value").child(inner))
}

fn rpc_steps(val: &JsonValue, ctx: &Ctx) -> XmppResult<Vec<Step>> {
    let id = format!("rpc-{}", ctx.ids.hex("rpc", 8));
    let call = El::new("query").attr("xmlns", NS_RPC).child(
        El::new("methodCall")
            .child(El::new("methodName").text(RPC_METHOD))
            .child(El::new("params").child(El::new("param").child(rpc_value(val)?))),
    );
    let response = El::new("query")
        .attr("xmlns", NS_RPC)
        .child(El::new("methodResponse").child(El::new("params").child(
            El::new("param").child(El::new("value").child(El::new("string").text("ACCEPTED"))),
        )));
    Ok(vec![Step {
        client: vec![ctx.c_iq(&id, call)],
        server: vec![ctx.s_result(&id, Some(response))],
    }])
}

fn ibb_steps(val: &JsonValue, ctx: &Ctx, block_size: u16) -> Vec<Step> {
    let bytes = emit_standard_json(val).into_bytes();
    let sid = format!("mystifier-{}", ctx.ids.hex("ibb-sid", 8));
    let tag = ctx.ids.hex("ibb", 6);
    let mut steps = Vec::new();
    let open_id = format!("ibb-open-{}", tag);
    steps.push(Step {
        client: vec![ctx.c_iq(
            &open_id,
            El::new("open")
                .attr("xmlns", NS_IBB)
                .attr("block-size", block_size.to_string())
                .attr("sid", sid.clone())
                .attr("stanza", "iq"),
        )],
        server: vec![ctx.s_result(&open_id, None)],
    });
    let mut seq: u16 = 0;
    for (i, chunk) in bytes.chunks(usize::from(block_size.max(1))).enumerate() {
        let id = format!("ibb-data-{}-{}", i, tag);
        steps.push(Step {
            client: vec![ctx.c_iq(
                &id,
                El::new("data")
                    .attr("xmlns", NS_IBB)
                    .attr("seq", seq.to_string())
                    .attr("sid", sid.clone())
                    .text(base64_encode(chunk)),
            )],
            server: vec![ctx.s_result(&id, None)],
        });
        // XEP-0047 §2.2: after 65535 the counter starts again at 0.
        seq = seq.wrapping_add(1);
    }
    let close_id = format!("ibb-close-{}", tag);
    steps.push(Step {
        client: vec![ctx.c_iq(
            &close_id,
            El::new("close").attr("xmlns", NS_IBB).attr("sid", sid),
        )],
        server: vec![ctx.s_result(&close_id, None)],
    });
    steps
}

fn pubsub_steps(val: &JsonValue, ctx: &Ctx) -> Vec<Step> {
    let json = xml_safe_json(val);
    let item_id = ctx.ids.hex("item", 32);
    let id = format!("publish-{}", ctx.ids.hex("publish", 8));
    let publish = El::new("pubsub").attr("xmlns", NS_PUBSUB).child(
        El::new("publish").attr("node", APP_NS).child(
            El::new("item")
                .attr("id", item_id.clone())
                .child(json_container(&json)),
        ),
    );
    let ack = El::new("pubsub").attr("xmlns", NS_PUBSUB).child(
        El::new("publish")
            .attr("node", APP_NS)
            .child(El::new("item").attr("id", item_id.clone())),
    );
    let client_jid = ctx.client_jid();
    let notification = El::new("message")
        .attr("from", SERVICE)
        .attr("to", bare_jid(&client_jid))
        .attr("id", format!("notify-{}", ctx.ids.hex("notify", 8)))
        .child(
            El::new("event").attr("xmlns", NS_PUBSUB_EVENT).child(
                El::new("items").attr("node", APP_NS).child(
                    El::new("item")
                        .attr("id", item_id)
                        .child(json_container(&json)),
                ),
            ),
        );
    vec![Step {
        client: vec![ctx.c_iq(&id, publish)],
        server: vec![ctx.s_result(&id, Some(ack)), notification],
    }]
}

fn form_type_field() -> El {
    El::new("field")
        .attr("type", "hidden")
        .attr("var", "FORM_TYPE")
        .child(El::new("value").text(APP_NS))
}

fn escape_segment(key: &str, top_level: bool) -> String {
    if top_level && key == "FORM_TYPE" {
        return "%46ORM_TYPE".to_string();
    }
    let mut out = String::with_capacity(key.len());
    for (i, c) in key.chars().enumerate() {
        match c {
            '%' => out.push_str("%25"),
            '.' => out.push_str("%2E"),
            '#' if i == 0 => out.push_str("%23"),
            _ => out.push(c),
        }
    }
    out
}

fn is_scalar(v: &JsonValue) -> bool {
    !matches!(v, JsonValue::Array(_) | JsonValue::Object(_))
}

fn scalar_text(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        JsonValue::Null => String::new(),
        other => emit_standard_json(other),
    }
}

fn form_field(var: &str, ty: &'static str, values: &[String]) -> XmppResult<El> {
    check_xml_text(var, "form field name")?;
    let mut f = El::new("field").attr("type", ty).attr("var", var);
    for v in values {
        check_xml_text(v, "form field value")?;
        f = f.child(El::new("value").text(v.clone()));
    }
    Ok(f)
}

fn flatten_form(
    v: &JsonValue,
    path: &mut Vec<String>,
    out: &mut Vec<El>,
    seen: &mut HashSet<String>,
) -> XmppResult<()> {
    let var = path.join(".");
    let mut leaf = |ty: &'static str, values: Vec<String>, out: &mut Vec<El>| {
        if !seen.insert(var.clone()) {
            return fail(format!(
                "duplicate form field '{}' (duplicate JSON key)",
                var
            ));
        }
        out.push(form_field(&var, ty, &values)?);
        Ok(())
    };
    match v {
        JsonValue::Object(members) if !members.is_empty() => {
            for (k, child) in members {
                path.push(escape_segment(k, false));
                flatten_form(child, path, out, seen)?;
                path.pop();
            }
            Ok(())
        }
        JsonValue::Object(_) | JsonValue::Null => leaf("text-single", Vec::new(), out),
        JsonValue::Array(items) if items.iter().all(is_scalar) => {
            leaf("list-multi", items.iter().map(scalar_text).collect(), out)
        }
        JsonValue::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                path.push(format!("#{}", i));
                flatten_form(child, path, out, seen)?;
                path.pop();
            }
            Ok(())
        }
        JsonValue::Bool(b) => leaf("boolean", vec![if *b { "1" } else { "0" }.to_string()], out),
        JsonValue::String(s) if s.contains('\n') => leaf(
            "text-multi",
            s.split('\n').map(str::to_string).collect(),
            out,
        ),
        other => leaf("text-single", vec![scalar_text(other)], out),
    }
}

fn form_fields(val: &JsonValue) -> XmppResult<Vec<El>> {
    let mut out = vec![form_type_field()];
    let mut seen = HashSet::new();
    match val {
        JsonValue::Object(members) => {
            for (k, child) in members {
                let mut path = vec![escape_segment(k, true)];
                flatten_form(child, &mut path, &mut out, &mut seen)?;
            }
        }
        other => {
            let mut path = vec!["#".to_string()];
            flatten_form(other, &mut path, &mut out, &mut seen)?;
        }
    }
    Ok(out)
}

fn forms_steps(val: &JsonValue, ctx: &Ctx) -> XmppResult<Vec<Step>> {
    let fields = form_fields(val)?;
    let session = format!("ingest:{}", ctx.ids.hex("session", 12));
    let exec_id = format!("exec-{}", ctx.ids.hex("exec1", 8));
    let submit_id = format!("exec-{}", ctx.ids.hex("exec2", 8));
    let execute = El::new("command")
        .attr("xmlns", NS_COMMANDS)
        .attr("node", COMMAND_NODE)
        .attr("action", "execute");
    let blank_form =
        El::new("command")
            .attr("xmlns", NS_COMMANDS)
            .attr("sessionid", session.clone())
            .attr("node", COMMAND_NODE)
            .attr("status", "executing")
            .child(
                El::new("actions")
                    .attr("execute", "complete")
                    .child(El::new("complete")),
            )
            .child(
                El::new("x")
                    .attr("xmlns", NS_XDATA)
                    .attr("type", "form")
                    .child(El::new("title").text("Mystifier Payload Ingestion (Form 27B/6)"))
                    .child(El::new("instructions").text(
                        "Submit every payload member as an additional field (XEP-0004 §3.4).",
                    ))
                    .child(form_type_field()),
            );
    let submit = El::new("command")
        .attr("xmlns", NS_COMMANDS)
        .attr("sessionid", session.clone())
        .attr("node", COMMAND_NODE)
        .attr("action", "complete")
        .child(
            El::new("x")
                .attr("xmlns", NS_XDATA)
                .attr("type", "submit")
                .children(fields),
        );
    let completed = El::new("command")
        .attr("xmlns", NS_COMMANDS)
        .attr("sessionid", session)
        .attr("node", COMMAND_NODE)
        .attr("status", "completed")
        .child(
            El::new("note")
                .attr("type", "info")
                .text("Payload ingested. Please retain this transcript for audit."),
        );
    Ok(vec![
        Step {
            client: vec![ctx.c_iq(&exec_id, execute)],
            server: vec![ctx.s_result(&exec_id, Some(blank_form))],
        },
        Step {
            client: vec![ctx.c_iq(&submit_id, submit)],
            server: vec![ctx.s_result(&submit_id, Some(completed))],
        },
    ])
}

// ============================================================================
// Encoding: transports
// ============================================================================

const ENTRY_INDENT: &str = "   ";

fn client_stream_header() -> El {
    El::new("stream:stream")
        .attr("from", CLIENT_BARE)
        .attr("to", DOMAIN)
        .attr("version", "1.0")
        .attr("xml:lang", "en")
        .attr("xmlns", NS_CLIENT)
        .attr("xmlns:stream", NS_STREAM)
}

fn server_stream_header(id: &str) -> El {
    El::new("stream:stream")
        .attr("from", DOMAIN)
        .attr("id", id)
        .attr("to", CLIENT_BARE)
        .attr("version", "1.0")
        .attr("xml:lang", "en")
        .attr("xmlns", NS_CLIENT)
        .attr("xmlns:stream", NS_STREAM)
}

fn sasl_plain_auth() -> El {
    // RFC 4616: [authzid] NUL authcid NUL passwd (authzid omitted).
    let msg = format!("\0{}\0{}", SASL_USER, FAKE_SECRET);
    El::new("auth")
        .attr("xmlns", NS_SASL)
        .attr("mechanism", "PLAIN")
        .text(base64_encode(msg.as_bytes()))
}

fn mechanisms_feature() -> El {
    El::new("mechanisms")
        .attr("xmlns", NS_SASL)
        .child(El::new("mechanism").text("PLAIN"))
}

fn bind_request(id: &str) -> El {
    El::new("iq").attr("id", id).attr("type", "set").child(
        El::new("bind")
            .attr("xmlns", NS_BIND)
            .child(El::new("resource").text(RESOURCE)),
    )
}

fn bind_result(id: &str) -> El {
    El::new("iq").attr("id", id).attr("type", "result").child(
        El::new("bind")
            .attr("xmlns", NS_BIND)
            .child(El::new("jid").text(format!("{}/{}", CLIENT_BARE, RESOURCE))),
    )
}

struct Entries {
    out: Vec<String>,
}

impl Entries {
    fn push(&mut self, dir: char, body: String) {
        self.out.push(format!("{}: {}", dir, body));
    }

    fn el(&mut self, dir: char, el: &El) {
        self.push(dir, el.to_string_with(ENTRY_INDENT));
    }

    fn open(&mut self, dir: char, header: &El) {
        let mut s = String::from("<?xml version='1.0'?>\n");
        s.push_str(ENTRY_INDENT);
        header.render_open(&mut s, false);
        self.push(dir, s);
    }

    fn finish(self) -> String {
        let mut s = self.out.join("\n\n");
        s.push('\n');
        s
    }
}

fn render_tcp(steps: &[Step], ids: &Ids) -> String {
    let mut e = Entries { out: Vec::new() };
    // RFC 6120 §9.1.1: TLS.
    e.open('C', &client_stream_header());
    e.open('S', &server_stream_header(&ids.stream_id("stream-1")));
    e.el(
        'S',
        &El::new("stream:features").child(
            El::new("starttls")
                .attr("xmlns", NS_TLS)
                .child(El::new("required")),
        ),
    );
    e.el('C', &El::new("starttls").attr("xmlns", NS_TLS));
    e.el('S', &El::new("proceed").attr("xmlns", NS_TLS));
    // §9.1.2: SASL over the TLS-protected stream.
    e.open('C', &client_stream_header());
    e.open('S', &server_stream_header(&ids.stream_id("stream-2")));
    e.el('S', &El::new("stream:features").child(mechanisms_feature()));
    e.el('C', &sasl_plain_auth());
    e.el('S', &El::new("success").attr("xmlns", NS_SASL));
    // §9.1.3: resource binding.
    e.open('C', &client_stream_header());
    e.open('S', &server_stream_header(&ids.stream_id("stream-3")));
    e.el(
        'S',
        &El::new("stream:features").child(El::new("bind").attr("xmlns", NS_BIND)),
    );
    let bind_id = format!("bind-{}", ids.hex("bind", 8));
    e.el('C', &bind_request(&bind_id));
    e.el('S', &bind_result(&bind_id));
    // §9.1.4: stanza exchange.
    for step in steps {
        for c in &step.client {
            e.el('C', c);
        }
        for s in &step.server {
            e.el('S', s);
        }
    }
    // §9.1.5: close.
    e.push('C', "</stream:stream>".to_string());
    e.push('S', "</stream:stream>".to_string());
    e.finish()
}

fn component_stream_id(ids: &Ids) -> String {
    ids.hex("component-stream", 8).to_ascii_uppercase()
}

fn render_component(steps: &[Step], ids: &Ids) -> String {
    let mut e = Entries { out: Vec::new() };
    // XEP-0114 §3, Examples 1-4.
    let stream_id = component_stream_id(ids);
    e.open(
        'C',
        &El::new("stream:stream")
            .attr("xmlns", NS_COMPONENT)
            .attr("xmlns:stream", NS_STREAM)
            .attr("to", COMPONENT_DOMAIN),
    );
    e.open(
        'S',
        &El::new("stream:stream")
            .attr("xmlns:stream", NS_STREAM)
            .attr("xmlns", NS_COMPONENT)
            .attr("from", COMPONENT_DOMAIN)
            .attr("id", stream_id.clone()),
    );
    e.el(
        'C',
        &El::new("handshake").text(component_handshake(&stream_id, FAKE_SECRET)),
    );
    e.el('S', &El::new("handshake"));
    for step in steps {
        for c in &step.client {
            e.el('C', c);
        }
        for s in &step.server {
            e.el('S', s);
        }
    }
    e.push('C', "</stream:stream>".to_string());
    e.push('S', "</stream:stream>".to_string());
    e.finish()
}

fn http_request(body: &El) -> String {
    let xml = body.to_string_with("");
    format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}\r\n",
        BOSH_PATH,
        BOSH_HOST,
        xml.len(),
        xml
    )
}

fn http_response(body: &El) -> String {
    let xml = body.to_string_with("");
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}\r\n",
        xml.len(),
        xml
    )
}

fn bosh_body() -> El {
    El::new("body")
}

fn render_bosh(steps: &[Step], ids: &Ids) -> String {
    let mut out = String::new();
    let mut rid = ids.rid();
    let sid = ids.hex("bosh-sid", 20);
    let stanza = |el: &El| el.clone().with_attr_if_missing("xmlns", NS_CLIENT);
    // XEP-0206 §5 / XEP-0124 §7.1: session creation.
    out.push_str(&http_request(
        &bosh_body()
            .attr("content", "text/xml; charset=utf-8")
            .attr("from", CLIENT_BARE)
            .attr("hold", "1")
            .attr("rid", rid.to_string())
            .attr("to", DOMAIN)
            .attr("ver", "1.6")
            .attr("wait", "60")
            .attr("xml:lang", "en")
            .attr("xmpp:version", "1.0")
            .attr("xmlns", NS_HTTPBIND)
            .attr("xmlns:xmpp", NS_XBOSH),
    ));
    out.push_str(&http_response(
        &bosh_body()
            .attr("wait", "60")
            .attr("inactivity", "30")
            .attr("polling", "5")
            .attr("requests", "2")
            .attr("hold", "1")
            .attr("from", DOMAIN)
            .attr("sid", sid.clone())
            .attr("ver", "1.6")
            .attr("xmpp:restartlogic", "true")
            .attr("xmpp:version", "1.0")
            .attr("authid", ids.stream_id("stream-1"))
            .attr("xmlns", NS_HTTPBIND)
            .attr("xmlns:xmpp", NS_XBOSH)
            .attr("xmlns:stream", NS_STREAM)
            .child(El::new("stream:features").child(mechanisms_feature())),
    ));
    // Every later request carries the next rid (XEP-0124 §14.1) and the session id.
    let next = |_: &mut String, rid: &mut u64| -> El {
        *rid += 1;
        bosh_body()
            .attr("rid", rid.to_string())
            .attr("sid", sid.clone())
    };
    // SASL (XEP-0206 §6).
    let req = next(&mut out, &mut rid)
        .attr("xmlns", NS_HTTPBIND)
        .child(sasl_plain_auth());
    out.push_str(&http_request(&req));
    out.push_str(&http_response(
        &bosh_body()
            .attr("xmlns", NS_HTTPBIND)
            .child(El::new("success").attr("xmlns", NS_SASL)),
    ));
    // Stream restart (XEP-0206 §5).
    let req = next(&mut out, &mut rid)
        .attr("to", DOMAIN)
        .attr("xml:lang", "en")
        .attr("xmpp:restart", "true")
        .attr("xmlns", NS_HTTPBIND)
        .attr("xmlns:xmpp", NS_XBOSH);
    out.push_str(&http_request(&req));
    out.push_str(&http_response(
        &bosh_body()
            .attr("xmlns", NS_HTTPBIND)
            .attr("xmlns:stream", NS_STREAM)
            .child(El::new("stream:features").child(El::new("bind").attr("xmlns", NS_BIND))),
    ));
    // Resource binding.
    let bind_id = format!("bind-{}", ids.hex("bind", 8));
    let req = next(&mut out, &mut rid)
        .attr("xmlns", NS_HTTPBIND)
        .child(stanza(&bind_request(&bind_id)));
    out.push_str(&http_request(&req));
    out.push_str(&http_response(
        &bosh_body()
            .attr("xmlns", NS_HTTPBIND)
            .child(stanza(&bind_result(&bind_id))),
    ));
    for step in steps {
        let req = next(&mut out, &mut rid)
            .attr("xmlns", NS_HTTPBIND)
            .children(step.client.iter().map(stanza));
        out.push_str(&http_request(&req));
        out.push_str(&http_response(
            &bosh_body()
                .attr("xmlns", NS_HTTPBIND)
                .children(step.server.iter().map(stanza)),
        ));
    }
    // Termination (XEP-0124 §13, XEP-0206 §7.1).
    let req = next(&mut out, &mut rid)
        .attr("type", "terminate")
        .attr("xmlns", NS_HTTPBIND)
        .child(stanza(&El::new("presence").attr("type", "unavailable")));
    out.push_str(&http_request(&req));
    out.push_str(&http_response(
        &bosh_body()
            .attr("type", "terminate")
            .attr("xmlns", NS_HTTPBIND),
    ));
    out
}

/// Iterative nesting-depth check of a JSON value.
fn json_depth_ok(val: &JsonValue, max: usize) -> bool {
    let mut stack: Vec<(&JsonValue, usize)> = vec![(val, 0)];
    while let Some((v, d)) = stack.pop() {
        let kids: Box<dyn Iterator<Item = &JsonValue>> = match v {
            JsonValue::Array(items) => Box::new(items.iter()),
            JsonValue::Object(m) => Box::new(m.iter().map(|(_, v)| v)),
            _ => continue,
        };
        if d + 1 > max {
            return false;
        }
        for k in kids {
            stack.push((k, d + 1));
        }
    }
    true
}

/// Encode `val` as an XMPP transcript (see the module documentation for the formats).
pub fn encode(val: &JsonValue, flavor: Flavor, transport: Transport) -> XmppResult<String> {
    encode_with_block_size(val, flavor, transport, IBB_BLOCK_SIZE)
}

/// [`encode`] with an explicit XEP-0047 `block-size` (bytes before base64; 1..=65535).
pub fn encode_with_block_size(
    val: &JsonValue,
    flavor: Flavor,
    transport: Transport,
    block_size: u16,
) -> XmppResult<String> {
    if block_size == 0 {
        return fail("IBB block-size must be between 1 and 65535");
    }
    if !json_depth_ok(val, MAX_JSON_DEPTH) {
        return fail(format!("payload nesting exceeds {} levels", MAX_JSON_DEPTH));
    }
    let json = emit_standard_json(val);
    if json.len() > MAX_PAYLOAD_BYTES {
        return fail(format!(
            "payload too large: {} bytes (limit {})",
            json.len(),
            MAX_PAYLOAD_BYTES
        ));
    }
    let ctx = Ctx {
        ids: Ids {
            seed: sha1(json.as_bytes()),
        },
        mode: if transport == Transport::Component {
            Mode::Component
        } else {
            Mode::Client
        },
    };
    let steps = match flavor {
        Flavor::Soap => soap_steps(val, &ctx),
        Flavor::JabberRpc => rpc_steps(val, &ctx)?,
        Flavor::Ibb => ibb_steps(val, &ctx, block_size),
        Flavor::Pubsub => pubsub_steps(val, &ctx),
        Flavor::Forms => forms_steps(val, &ctx)?,
    };
    Ok(match transport {
        Transport::Tcp => render_tcp(&steps, &ctx.ids),
        Transport::Bosh => render_bosh(&steps, &ctx.ids),
        Transport::Component => render_component(&steps, &ctx.ids),
    })
}

// ============================================================================
// Decoding: transports
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dir {
    C,
    S,
}

impl Dir {
    fn label(self) -> &'static str {
        match self {
            Dir::C => "client",
            Dir::S => "server",
        }
    }
}

/// Negotiated session: the application stanzas in transcript order.
struct Session {
    stanzas: Vec<(Dir, Element)>,
    client_jid: String,
    mode: Mode,
}

/// Maximum IBB / BOSH bookkeeping values from the specifications.
const BOSH_MAX_RID: u64 = 9_007_199_254_740_991;

fn strict_base64(s: &str, allow_whitespace: bool, what: &str) -> XmppResult<Vec<u8>> {
    let cleaned: String = if allow_whitespace {
        s.chars().filter(|c| !is_xml_space(*c)).collect()
    } else {
        s.to_string()
    };
    let b = cleaned.as_bytes();
    let alphabet = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    let ok =
        b.len().is_multiple_of(4) && pad <= 2 && b[..b.len() - pad].iter().all(|&c| alphabet(c));
    if !ok {
        return fail(format!("bad base64 in {} (RFC 4648 §4)", what));
    }
    base64_decode(&cleaned).map_err(|e| (ERROR_CODE, format!("bad base64 in {}: {}", what, e)))
}

fn check_stanza(dir: Dir, el: &Element, ns: &str) -> XmppResult<()> {
    if el.ns == ns && matches!(el.local.as_str(), "iq" | "message" | "presence") {
        Ok(())
    } else {
        fail(format!(
            "unexpected element <{}/> (namespace '{}') from the {}; expected a {} stanza",
            el.qname,
            el.ns,
            dir.label(),
            ns
        ))
    }
}

fn validate_sasl_plain(auth: &Element) -> XmppResult<()> {
    expect_el(auth, NS_SASL, "auth")?;
    if auth.attr("mechanism") != Some("PLAIN") {
        return fail("SASL mechanism must be PLAIN");
    }
    let raw = strict_base64(&auth.leaf_text()?, true, "SASL PLAIN initial response")?;
    // RFC 4616 §2: message = [authzid] UTF8NUL authcid UTF8NUL passwd
    let parts: Vec<&[u8]> = raw.split(|&b| b == 0).collect();
    match parts.as_slice() {
        [_, authcid, passwd] if !authcid.is_empty() && !passwd.is_empty() => {
            if *authcid != SASL_USER.as_bytes() || *passwd != FAKE_SECRET.as_bytes() {
                return fail("SASL PLAIN credentials rejected (not-authorized)");
            }
            Ok(())
        }
        _ => fail("malformed SASL PLAIN message (RFC 4616 §2)"),
    }
}

fn features_child<'e>(el: &'e Element, ns: &str, local: &str) -> XmppResult<&'e Element> {
    expect_el(el, NS_STREAM, "features")?;
    match el.element_only()?.into_iter().find(|f| f.is(ns, local)) {
        Some(f) => Ok(f),
        None => fail(format!("stream features lack <{}/> ('{}')", local, ns)),
    }
}

fn validate_mechanisms(features: &Element) -> XmppResult<()> {
    let mechs = features_child(features, NS_SASL, "mechanisms")?;
    for m in mechs.element_only()? {
        if m.is(NS_SASL, "mechanism") && m.leaf_text()?.trim() == "PLAIN" {
            return Ok(());
        }
    }
    fail("server does not offer SASL PLAIN")
}

fn validate_bind(
    req: &Element,
    res: &Element,
    ns: &str,
    expected_bare: &str,
) -> XmppResult<String> {
    if !req.is(ns, "iq") || req.attr("type") != Some("set") {
        return fail("expected the resource binding iq set (RFC 6120 §7)");
    }
    let id = req.req_attr("id")?;
    let bind = req.only_child()?;
    expect_el(bind, NS_BIND, "bind")?;
    if !res.is(ns, "iq") || res.attr("type") != Some("result") || res.attr("id") != Some(id) {
        return fail("expected the resource binding result with the same id");
    }
    let rbind = res.only_child()?;
    expect_el(rbind, NS_BIND, "bind")?;
    let jid_el = rbind.only_child()?;
    expect_el(jid_el, NS_BIND, "jid")?;
    let jid = jid_el.leaf_text()?.trim().to_string();
    match jid.split_once('/') {
        Some((bare, res)) if bare == expected_bare && !res.is_empty() => Ok(jid),
        _ => fail(format!(
            "bound JID '{}' does not belong to {}",
            jid, expected_bare
        )),
    }
}

// ----------------------------------------------------------------------------
// tcp / component transcripts
// ----------------------------------------------------------------------------

enum Ev {
    Open(Dir, Element),
    Stanza(Dir, Element),
    Close(Dir),
}

fn split_entries(t: &str) -> XmppResult<Vec<(Dir, String)>> {
    let mut entries: Vec<(Dir, String)> = Vec::new();
    for (n, line) in t.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(r) = line.strip_prefix("C: ") {
            entries.push((Dir::C, r.to_string()));
        } else if let Some(r) = line.strip_prefix("S: ") {
            entries.push((Dir::S, r.to_string()));
        } else if line.trim().is_empty() {
            continue;
        } else if line.starts_with(' ') {
            match entries.last_mut() {
                Some(e) => {
                    e.1.push('\n');
                    e.1.push_str(line);
                }
                None => {
                    return fail(format!(
                        "transcript line {} precedes the first entry",
                        n + 1
                    ))
                }
            }
        } else {
            return fail(format!(
                "unexpected transcript line {} (entries start with 'C: ' or 'S: ')",
                n + 1
            ));
        }
    }
    Ok(entries)
}

fn starts_stream(fragment: &str) -> bool {
    if fragment.starts_with("<?xml") {
        return true;
    }
    let Some(rest) = fragment.strip_prefix('<') else {
        return false;
    };
    let name: String = rest
        .chars()
        .take_while(|c| !is_xml_space(*c) && *c != '>' && *c != '/')
        .collect();
    name == "stream" || name.ends_with(":stream")
}

fn stream_events(entries: &[(Dir, String)]) -> XmppResult<Vec<Ev>> {
    let mut events: Vec<(usize, usize, Ev)> = Vec::new();
    let mut order = 0usize;
    for dir in [Dir::C, Dir::S] {
        // Segments: (text, [(offset, entry index)])
        let mut segments: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
        for (idx, (d, frag)) in entries.iter().enumerate() {
            if *d != dir {
                continue;
            }
            if starts_stream(frag) {
                segments.push((String::new(), Vec::new()));
            }
            let Some(seg) = segments.last_mut() else {
                return fail(format!(
                    "the {} stream does not begin with a stream header",
                    dir.label()
                ));
            };
            if !seg.0.is_empty() {
                seg.0.push('\n');
            }
            seg.1.push((seg.0.len(), idx));
            seg.0.push_str(frag);
        }
        if segments.is_empty() {
            return fail(format!("no {} stream in transcript", dir.label()));
        }
        let count = segments.len();
        for (si, (text, starts)) in segments.into_iter().enumerate() {
            let last = si + 1 == count;
            let what = format!("{} stream #{}", dir.label(), si + 1);
            let doc = parse_xml_checked(&text, !last, &what)?;
            if !last && doc.closed_at.is_some() {
                return fail(format!("{} was closed instead of restarted", what));
            }
            let entry_at = |off: usize| {
                starts
                    .iter()
                    .rev()
                    .find(|(o, _)| *o <= off)
                    .map(|(_, e)| *e)
                    .unwrap_or(0)
            };
            let mut root = doc.root;
            let children = std::mem::take(&mut root.children);
            events.push((entry_at(root.offset), order, Ev::Open(dir, root)));
            order += 1;
            for child in children {
                match child {
                    Node::El(e) => {
                        events.push((entry_at(e.offset), order, Ev::Stanza(dir, e)));
                        order += 1;
                    }
                    Node::Text(t) => {
                        if !t.chars().all(is_xml_space) {
                            return fail(format!("character data at the top level of {}", what));
                        }
                    }
                }
            }
            if let Some(at) = doc.closed_at {
                events.push((entry_at(at), order, Ev::Close(dir)));
                order += 1;
            }
        }
    }
    events.sort_by_key(|(entry, ord, _)| (*entry, *ord));
    Ok(events.into_iter().map(|(_, _, e)| e).collect())
}

struct Events {
    evs: std::vec::IntoIter<Ev>,
}

impl Events {
    fn next(&mut self, what: &str) -> XmppResult<Ev> {
        match self.evs.next() {
            Some(e) => Ok(e),
            None => fail(format!(
                "transcript ends early (truncated stream): expected {}",
                what
            )),
        }
    }

    fn open(&mut self, dir: Dir) -> XmppResult<Element> {
        match self.next("a stream header")? {
            Ev::Open(d, h) if d == dir => Ok(h),
            _ => fail(format!("expected the {} stream header", dir.label())),
        }
    }

    fn stanza(&mut self, dir: Dir, what: &str) -> XmppResult<Element> {
        match self.next(what)? {
            Ev::Stanza(d, e) if d == dir => Ok(e),
            Ev::Stanza(_, e) => fail(format!(
                "unexpected element <{}/> from the {}, expected {}",
                e.qname,
                dir.other().label(),
                what
            )),
            Ev::Open(..) => fail(format!("unexpected stream restart, expected {}", what)),
            Ev::Close(_) => fail(format!("stream closed early, expected {}", what)),
        }
    }
}

impl Dir {
    fn other(self) -> Dir {
        match self {
            Dir::C => Dir::S,
            Dir::S => Dir::C,
        }
    }
}

fn check_header(h: &Element, dir: Dir, ns: &str, seen_ids: &mut HashSet<String>) -> XmppResult<()> {
    expect_el(h, NS_STREAM, "stream")?;
    if !h.declares("", ns) {
        return fail(format!(
            "{} stream header must declare the default namespace '{}'",
            dir.label(),
            ns
        ));
    }
    if ns == NS_CLIENT {
        if h.attr("version") != Some("1.0") {
            return fail("stream header must carry version='1.0' (RFC 6120 §4.7.5)");
        }
        let (attr, want) = if dir == Dir::C {
            ("to", DOMAIN)
        } else {
            ("from", DOMAIN)
        };
        if h.attr(attr) != Some(want) {
            return fail(format!("stream header '{}' must be '{}'", attr, want));
        }
    } else {
        let attr = if dir == Dir::C { "to" } else { "from" };
        if h.attr(attr) != Some(COMPONENT_DOMAIN) {
            return fail(format!(
                "component stream header '{}' must be '{}' (XEP-0114 §3)",
                attr, COMPONENT_DOMAIN
            ));
        }
    }
    if dir == Dir::S {
        let id = h.req_attr("id")?;
        if id.is_empty() || !seen_ids.insert(id.to_string()) {
            return fail("server stream id missing or reused");
        }
    }
    Ok(())
}

fn finish_stream(ev: &mut Events, ns: &str, out: &mut Vec<(Dir, Element)>) -> XmppResult<()> {
    loop {
        match ev.next("stanzas or </stream:stream>")? {
            Ev::Stanza(d, e) => {
                check_stanza(d, &e, ns)?;
                out.push((d, e));
            }
            Ev::Close(Dir::C) => break,
            Ev::Close(Dir::S) => return fail("server closed the stream before the client"),
            Ev::Open(..) => return fail("unexpected stream restart after negotiation"),
        }
    }
    match ev.next("the server's </stream:stream>")? {
        Ev::Close(Dir::S) => {}
        _ => return fail("expected the server to close its stream"),
    }
    if ev.evs.next().is_some() {
        return fail("data after both streams were closed");
    }
    Ok(())
}

fn decode_stream_transcript(t: &str) -> XmppResult<(Session, Transport)> {
    let entries = split_entries(t)?;
    let mut ev = Events {
        evs: stream_events(&entries)?.into_iter(),
    };
    let mut ids = HashSet::new();
    let c1 = ev.open(Dir::C)?;
    let component = c1.declares("", NS_COMPONENT);
    let ns = if component { NS_COMPONENT } else { NS_CLIENT };
    check_header(&c1, Dir::C, ns, &mut ids)?;
    let s1 = ev.open(Dir::S)?;
    check_header(&s1, Dir::S, ns, &mut ids)?;
    let mut stanzas = Vec::new();
    if component {
        let hs = ev.stanza(Dir::C, "<handshake/>")?;
        expect_el(&hs, NS_COMPONENT, "handshake")?;
        let id = s1.req_attr("id")?;
        let want = component_handshake(id, FAKE_SECRET);
        if hs.leaf_text()?.trim() != want {
            return fail("XEP-0114 handshake digest mismatch (not-authorized)");
        }
        let ok = ev.stanza(Dir::S, "the empty <handshake/>")?;
        expect_el(&ok, NS_COMPONENT, "handshake")?;
        if !ok.children.is_empty() {
            return fail("server <handshake/> acknowledgement must be empty");
        }
        finish_stream(&mut ev, ns, &mut stanzas)?;
        let client_jid = match stanzas.iter().find(|(d, _)| *d == Dir::C) {
            Some((_, e)) => e.req_attr("from")?.to_string(),
            None => return fail("no stanzas from the component"),
        };
        let domain_ok = client_jid
            .split('/')
            .next()
            .and_then(|b| b.rsplit('@').next())
            == Some(COMPONENT_DOMAIN);
        if !domain_ok {
            return fail("component 'from' must be at the component's hostname (XEP-0114 §3)");
        }
        return Ok((
            Session {
                stanzas,
                client_jid,
                mode: Mode::Component,
            },
            Transport::Component,
        ));
    }
    // RFC 6120 §5: STARTTLS.
    let f1 = ev.stanza(Dir::S, "<stream:features/> with STARTTLS")?;
    features_child(&f1, NS_TLS, "starttls")?;
    let st = ev.stanza(Dir::C, "<starttls/>")?;
    expect_el(&st, NS_TLS, "starttls")?;
    let pr = ev.stanza(Dir::S, "<proceed/>")?;
    expect_el(&pr, NS_TLS, "proceed")?;
    // §6: SASL on the restarted stream.
    check_header(&ev.open(Dir::C)?, Dir::C, ns, &mut ids)?;
    check_header(&ev.open(Dir::S)?, Dir::S, ns, &mut ids)?;
    validate_mechanisms(&ev.stanza(Dir::S, "SASL stream features")?)?;
    validate_sasl_plain(&ev.stanza(Dir::C, "<auth/>")?)?;
    let ok = ev.stanza(Dir::S, "<success/>")?;
    expect_el(&ok, NS_SASL, "success")?;
    // §7: resource binding on the restarted stream.
    check_header(&ev.open(Dir::C)?, Dir::C, ns, &mut ids)?;
    check_header(&ev.open(Dir::S)?, Dir::S, ns, &mut ids)?;
    features_child(&ev.stanza(Dir::S, "bind stream features")?, NS_BIND, "bind")?;
    let req = ev.stanza(Dir::C, "the bind request")?;
    let res = ev.stanza(Dir::S, "the bind result")?;
    let client_jid = validate_bind(&req, &res, NS_CLIENT, CLIENT_BARE)?;
    finish_stream(&mut ev, ns, &mut stanzas)?;
    Ok((
        Session {
            stanzas,
            client_jid,
            mode: Mode::Client,
        },
        Transport::Tcp,
    ))
}

// ----------------------------------------------------------------------------
// BOSH transcripts
// ----------------------------------------------------------------------------

fn split_http(t: &str) -> XmppResult<Vec<String>> {
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    loop {
        while matches!(t.as_bytes().get(pos), Some(b'\r' | b'\n')) {
            pos += 1;
        }
        if pos >= t.len() {
            break;
        }
        let n = msgs.len() + 1;
        let rest = t.get(pos..).unwrap_or("");
        let head_len = match rest.find("\r\n\r\n") {
            Some(h) => h,
            None => {
                return fail(format!(
                    "HTTP message {} is truncated (no end of headers)",
                    n
                ))
            }
        };
        let head = rest.get(..head_len).unwrap_or("");
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or("");
        let is_request = msgs.len() % 2 == 0;
        let want = if is_request {
            "POST /http-bind HTTP/1.1"
        } else {
            "HTTP/1.1 200 OK"
        };
        if start != want {
            return fail(format!(
                "HTTP message {}: expected '{}', found '{}'",
                n,
                want,
                start.chars().take(60).collect::<String>()
            ));
        }
        let mut length: Option<usize> = None;
        let mut content_type = false;
        let mut host = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                return fail(format!("HTTP message {}: malformed header line", n));
            };
            let value = value.trim_matches(|c| c == ' ' || c == '\t');
            if name.is_empty() || name.contains(|c: char| c.is_ascii_whitespace()) {
                return fail(format!("HTTP message {}: malformed header name", n));
            }
            match name.to_ascii_lowercase().as_str() {
                "content-length" => {
                    if length.is_some()
                        || value.is_empty()
                        || value.len() > 9
                        || !value.bytes().all(|b| b.is_ascii_digit())
                    {
                        return fail(format!("HTTP message {}: invalid Content-Length", n));
                    }
                    length = value.parse().ok();
                }
                "content-type" => {
                    let v = value.to_ascii_lowercase().replace(' ', "");
                    if v != "text/xml;charset=utf-8" {
                        return fail(format!(
                            "HTTP message {}: Content-Type must be text/xml; charset=utf-8",
                            n
                        ));
                    }
                    content_type = true;
                }
                "host" => host = true,
                _ => {}
            }
        }
        let Some(len) = length else {
            return fail(format!("HTTP message {}: missing Content-Length", n));
        };
        if !content_type || (is_request && !host) {
            return fail(format!(
                "HTTP message {}: missing Content-Type or Host header",
                n
            ));
        }
        let body_start = pos + head_len + 4;
        let body = body_start
            .checked_add(len)
            .and_then(|end| t.get(body_start..end));
        match body {
            Some(b) => msgs.push(b.to_string()),
            None => {
                return fail(format!(
                    "HTTP message {}: Content-Length {} does not match the transcript (truncated)",
                    n, len
                ))
            }
        }
        pos = body_start + len;
    }
    if msgs.len() % 2 != 0 {
        return fail("BOSH request without a response (truncated)");
    }
    Ok(msgs)
}

fn parse_u64_attr(el: &Element, name: &str) -> XmppResult<u64> {
    let v = el.req_attr(name)?;
    if v.is_empty() || v.len() > 16 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return fail(format!("BOSH attribute '{}' is not a valid integer", name));
    }
    v.parse().map_err(|_| {
        (
            ERROR_CODE,
            format!("BOSH attribute '{}' out of range", name),
        )
    })
}

fn validate_session_request(body: &Element, domain: &str) -> XmppResult<u64> {
    expect_el(body, NS_HTTPBIND, "body")?;
    if body.attr("sid").is_some() {
        return fail("the session creation request must not carry 'sid' (XEP-0124 §7.1)");
    }
    let rid = parse_u64_attr(body, "rid")?;
    if rid == 0 || rid > BOSH_MAX_RID {
        return fail("initial 'rid' out of range (XEP-0124 §14.1)");
    }
    parse_u64_attr(body, "hold")?;
    parse_u64_attr(body, "wait")?;
    if body.attr("to") != Some(domain) {
        return fail(format!("BOSH session 'to' must be '{}'", domain));
    }
    if body.attr_ns(NS_XBOSH, "version") != Some("1.0") {
        return fail("BOSH session request lacks xmpp:version='1.0' (XEP-0206 §5)");
    }
    body.expect_empty()?;
    Ok(rid)
}

fn validate_session_response(body: &Element) -> XmppResult<String> {
    expect_el(body, NS_HTTPBIND, "body")?;
    let sid = body.req_attr("sid")?.to_string();
    if sid.is_empty() {
        return fail("empty BOSH 'sid'");
    }
    parse_u64_attr(body, "wait")?;
    parse_u64_attr(body, "requests")?;
    if body.attr_ns(NS_XBOSH, "version") != Some("1.0") {
        return fail("BOSH session response lacks xmpp:version='1.0' (XEP-0206 §5)");
    }
    validate_mechanisms(body.only_child()?)?;
    Ok(sid)
}

fn decode_bosh(t: &str) -> XmppResult<Session> {
    let msgs = split_http(t)?;
    let mut bodies = Vec::with_capacity(msgs.len());
    for (i, m) in msgs.iter().enumerate() {
        let what = format!("BOSH body #{}", i + 1);
        let b = parse_element(m, &what)?;
        expect_el(&b, NS_HTTPBIND, "body")?;
        bodies.push(b);
    }
    let pairs: Vec<(&Element, &Element)> = bodies
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[req, res]| (req, res))
        .collect();
    if pairs.len() < 5 {
        return fail("BOSH transcript ends early (truncated session)");
    }
    let mut rid = validate_session_request(pairs[0].0, DOMAIN)?;
    let sid = validate_session_response(pairs[0].1)?;
    let last = pairs.len() - 1;
    for (i, (req, res)) in pairs.iter().enumerate().skip(1) {
        if req.attr("sid") != Some(sid.as_str()) {
            return fail(format!(
                "BOSH request #{} has a wrong or missing 'sid'",
                i + 1
            ));
        }
        let got = parse_u64_attr(req, "rid")?;
        let want = rid.checked_add(1).filter(|r| *r <= BOSH_MAX_RID);
        if Some(got) != want {
            return fail(format!(
                "rid out of order: expected {}, got {} (XEP-0124 §14.1)",
                rid.saturating_add(1),
                got
            ));
        }
        rid = got;
        let terminating = req.attr("type") == Some("terminate");
        if terminating != (i == last) || (res.attr("type") == Some("terminate")) != (i == last) {
            return fail("BOSH session terminated at the wrong point");
        }
    }
    // SASL
    validate_sasl_plain(pairs[1].0.only_child()?)?;
    expect_el(pairs[1].1.only_child()?, NS_SASL, "success")?;
    // Restart
    if pairs[2].0.attr_ns(NS_XBOSH, "restart") != Some("true") {
        return fail("expected the xmpp:restart='true' request (XEP-0206 §5)");
    }
    pairs[2].0.expect_empty()?;
    features_child(pairs[2].1.only_child()?, NS_BIND, "bind")?;
    // Bind
    let client_jid = validate_bind(
        pairs[3].0.only_child()?,
        pairs[3].1.only_child()?,
        NS_CLIENT,
        CLIENT_BARE,
    )?;
    let mut stanzas = Vec::new();
    for (req, res) in &pairs[4..last] {
        for (dir, body) in [(Dir::C, *req), (Dir::S, *res)] {
            for e in body.element_only()? {
                check_stanza(dir, e, NS_CLIENT)?;
                stanzas.push((dir, e.clone()));
            }
        }
    }
    for e in pairs[last].0.element_only()? {
        check_stanza(Dir::C, e, NS_CLIENT)?;
    }
    pairs[last].1.expect_empty()?;
    Ok(Session {
        stanzas,
        client_jid,
        mode: Mode::Client,
    })
}

// ============================================================================
// Decoding: flavors
// ============================================================================

struct Cur<'a> {
    st: &'a [(Dir, Element)],
    i: usize,
    client_jid: &'a str,
    mode: Mode,
    ids: HashSet<String>,
}

impl<'a> Cur<'a> {
    fn next(&mut self, what: &str) -> XmppResult<(Dir, &'a Element)> {
        match self.st.get(self.i) {
            Some((d, e)) => {
                self.i += 1;
                Ok((*d, e))
            }
            None => fail(format!("transcript ends early: expected {}", what)),
        }
    }

    fn peek_client_payload(&self) -> Option<&'a Element> {
        match self.st.get(self.i) {
            Some((Dir::C, iq)) => iq.elements().next(),
            _ => None,
        }
    }

    /// An iq set from the gateway to the ESB; returns (iq, its single payload, id).
    fn client_set(&mut self, what: &str) -> XmppResult<(&'a Element, String)> {
        let (d, iq) = self.next(what)?;
        if d != Dir::C || iq.local != "iq" || iq.attr("type") != Some("set") {
            return fail(format!(
                "expected an iq set from the client carrying {}",
                what
            ));
        }
        if iq.attr("to") != Some(SERVICE) {
            return fail(format!("iq must be addressed to {}", SERVICE));
        }
        match (self.mode, iq.attr("from")) {
            (Mode::Component, None) => {
                return fail("component stanzas must carry 'from' (XEP-0114 §3)")
            }
            (_, Some(f)) if f != self.client_jid => {
                return fail(format!("unexpected sender '{}'", f))
            }
            _ => {}
        }
        let id = iq.req_attr("id")?.to_string();
        if id.is_empty() || !self.ids.insert(id.clone()) {
            return fail(format!("iq id '{}' is empty or reused", id));
        }
        Ok((iq.only_child()?, id))
    }

    /// The ESB's iq result for `id`.
    fn server_result(&mut self, id: &str) -> XmppResult<Option<&'a Element>> {
        let (d, iq) = self.next("the iq result")?;
        if d != Dir::S || iq.local != "iq" {
            return fail(format!("expected the server's iq result for '{}'", id));
        }
        if iq.attr("id") != Some(id) {
            return fail(format!(
                "iq result id '{}' does not match request '{}'",
                iq.attr("id").unwrap_or(""),
                id
            ));
        }
        match iq.attr("type") {
            Some("result") => {}
            Some("error") => return fail(format!("the ESB answered iq '{}' with an error", id)),
            _ => return fail("iq response must be of type 'result'"),
        }
        if iq.attr("from") != Some(SERVICE) || iq.attr("to") != Some(self.client_jid) {
            return fail("iq result has unexpected 'from' or 'to'");
        }
        let kids = iq.element_only()?;
        match kids.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some(one)),
            _ => fail("iq result must have at most one child element"),
        }
    }

    fn finish(&self) -> XmppResult<()> {
        match self.st.get(self.i) {
            None => Ok(()),
            Some((_, e)) => fail(format!(
                "unexpected stanza <{}/> after the exchange",
                e.qname
            )),
        }
    }
}

/// Bounded-depth JSON text → value (the crate parser is recursive).
fn parse_json_text(text: &str, what: &str) -> XmppResult<JsonValue> {
    let t = text.trim_matches(is_xml_space);
    if t.is_empty() {
        return fail(format!("{} is empty", what));
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for b in t.bytes() {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return fail(format!(
                        "{} nesting exceeds {} levels",
                        what, MAX_JSON_DEPTH
                    ));
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    parse_standard_json(t).map_err(|e| (ERROR_CODE, format!("{} is not valid JSON: {}", what, e)))
}

fn json_from_container(el: &Element, what: &str) -> XmppResult<(String, JsonValue)> {
    expect_el(el, NS_JSON, "json")?;
    let text = el.leaf_text()?;
    let v = parse_json_text(&text, what)?;
    Ok((text, v))
}

fn decode_soap(cur: &mut Cur) -> XmppResult<JsonValue> {
    let (env, id) = cur.client_set("a SOAP envelope")?;
    expect_el(env, NS_SOAP_ENV, "Envelope")?;
    let parts = env.element_only()?;
    let body = match parts.as_slice() {
        [header, body] => {
            expect_el(header, NS_SOAP_ENV, "Header")?;
            for block in header.element_only()? {
                let must = block.attr_ns(NS_SOAP_ENV, "mustUnderstand");
                let understood = block.is(APP_NS, "transaction");
                if !understood && matches!(must, Some("true" | "1")) {
                    return fail(format!(
                        "SOAP header <{}/> must be understood but is not (env:MustUnderstand)",
                        block.qname
                    ));
                }
            }
            *body
        }
        [body] => *body,
        _ => return fail("SOAP envelope must contain an optional Header and a Body"),
    };
    expect_el(body, NS_SOAP_ENV, "Body")?;
    let op = body.only_child()?;
    expect_el(op, APP_NS, "SubmitPayload")?;
    let (text, value) = json_from_container(op.only_child()?, "SOAP payload")?;
    let resp = match cur.server_result(&id)? {
        Some(r) => r,
        None => return fail("SOAP iq result lacks the response envelope (XEP-0072 §2.1)"),
    };
    expect_el(resp, NS_SOAP_ENV, "Envelope")?;
    let rbody = match resp.element_only()?.last() {
        Some(b) => *b,
        None => return fail("SOAP response envelope is empty"),
    };
    expect_el(rbody, NS_SOAP_ENV, "Body")?;
    let r = rbody.only_child()?;
    if r.is(NS_SOAP_ENV, "Fault") {
        return fail("the ESB returned a SOAP fault");
    }
    expect_el(r, APP_NS, "SubmitPayloadResponse")?;
    let mut status = None;
    let mut digest = None;
    for e in r.element_only()? {
        if e.is(APP_NS, "status") {
            status = Some(e.leaf_text()?);
        } else if e.is(APP_NS, "digest") {
            digest = Some(e.leaf_text()?);
        }
    }
    if status.as_deref() != Some("ACCEPTED") {
        return fail("SOAP response status is not ACCEPTED");
    }
    if digest.as_deref().map(str::trim) != Some(hex_encode(&sha1(text.as_bytes())).as_str()) {
        return fail("SOAP response digest does not match the payload");
    }
    cur.finish()?;
    Ok(value)
}

fn rpc_child<'e>(el: &'e Element, local: &str) -> XmppResult<&'e Element> {
    let c = el.only_child()?;
    expect_el(c, NS_RPC, local)?;
    Ok(c)
}

fn rpc_decode_value(value: &Element) -> XmppResult<JsonValue> {
    expect_el(value, NS_RPC, "value")?;
    let kids: Vec<&Element> = value.elements().collect();
    let inner = match kids.as_slice() {
        [] => return Ok(JsonValue::String(value.leaf_text()?)),
        [_] => value.only_child()?,
        _ => return fail("XML-RPC <value/> must contain one type element"),
    };
    if inner.ns != NS_RPC {
        return fail(format!(
            "unexpected element <{}/> in XML-RPC value",
            inner.qname
        ));
    }
    let text = || -> XmppResult<String> { inner.leaf_text() };
    Ok(match inner.local.as_str() {
        "i4" | "int" => {
            let t = text()?;
            match t.trim().parse::<i32>() {
                Ok(n) => JsonValue::Int(i64::from(n)),
                Err(_) => return fail(format!("invalid XML-RPC int '{}'", t.trim())),
            }
        }
        "boolean" => match text()?.trim() {
            "1" => JsonValue::Bool(true),
            "0" => JsonValue::Bool(false),
            other => return fail(format!("invalid XML-RPC boolean '{}'", other)),
        },
        "string" => JsonValue::String(text()?),
        "double" => {
            let t = text()?;
            let t = t.trim();
            let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
            let (ip, fp) = match digits.split_once('.') {
                Some((a, b)) => (a, Some(b)),
                None => (digits, None),
            };
            let valid = ip.bytes().all(|b| b.is_ascii_digit())
                && fp.is_none_or(|f| f.bytes().all(|b| b.is_ascii_digit()))
                && (ip.len() + fp.map_or(0, str::len)) > 0
                && t.len() <= 400;
            if !valid {
                return fail(format!("invalid XML-RPC double '{}'", t));
            }
            match (fp, t.parse::<i64>()) {
                (None, Ok(n)) => JsonValue::Int(n),
                _ => match t.parse::<f64>() {
                    Ok(f) if f.is_finite() => JsonValue::Float(f),
                    _ => return fail(format!("XML-RPC double '{}' out of range", t)),
                },
            }
        }
        "base64" => {
            let bytes = strict_base64(&text()?, true, "XML-RPC base64")?;
            match String::from_utf8(bytes) {
                Ok(s) => JsonValue::String(s),
                Err(_) => return fail("XML-RPC base64 is not UTF-8 text"),
            }
        }
        "nil" => {
            inner.expect_empty()?;
            JsonValue::Null
        }
        "dateTime.iso8601" => JsonValue::String(text()?.trim().to_string()),
        "array" => {
            let data = rpc_child(inner, "data")?;
            let mut items = Vec::new();
            for v in data.element_only()? {
                items.push(rpc_decode_value(v)?);
            }
            JsonValue::Array(items)
        }
        "struct" => {
            let mut members = Vec::new();
            for m in inner.element_only()? {
                expect_el(m, NS_RPC, "member")?;
                match m.element_only()?.as_slice() {
                    [name, v] => {
                        expect_el(name, NS_RPC, "name")?;
                        members.push((name.leaf_text()?, rpc_decode_value(v)?));
                    }
                    _ => return fail("XML-RPC <member/> must contain <name/> and <value/>"),
                }
            }
            JsonValue::Object(members)
        }
        other => return fail(format!("unknown XML-RPC type <{}/>", other)),
    })
}

fn decode_rpc(cur: &mut Cur) -> XmppResult<JsonValue> {
    let (query, id) = cur.client_set("a jabber:iq:rpc query")?;
    expect_el(query, NS_RPC, "query")?;
    let call = rpc_child(query, "methodCall")?;
    let parts = call.element_only()?;
    let (name, params) = match parts.as_slice() {
        [n, p] => (*n, *p),
        _ => return fail("methodCall must contain methodName and params"),
    };
    expect_el(name, NS_RPC, "methodName")?;
    if name.leaf_text()?.trim() != RPC_METHOD {
        return fail(format!("unknown XML-RPC method (expected {})", RPC_METHOD));
    }
    expect_el(params, NS_RPC, "params")?;
    let param = rpc_child(params, "param")?;
    let value = rpc_decode_value(param.only_child()?)?;
    let resp = match cur.server_result(&id)? {
        Some(r) => r,
        None => return fail("Jabber-RPC result lacks the methodResponse"),
    };
    expect_el(resp, NS_RPC, "query")?;
    let mr = rpc_child(resp, "methodResponse")?;
    let inner = mr.only_child()?;
    if inner.is(NS_RPC, "fault") {
        return fail("the ESB returned an XML-RPC fault");
    }
    expect_el(inner, NS_RPC, "params")?;
    let ack = rpc_decode_value(rpc_child(inner, "param")?.only_child()?)?;
    if ack != JsonValue::String("ACCEPTED".to_string()) {
        return fail("Jabber-RPC response is not ACCEPTED");
    }
    cur.finish()?;
    Ok(value)
}

/// XEP-0047 §2.2 sequence tracking: starts at 0, +1 per chunk, wraps after 65535.
struct IbbSeq {
    next: u16,
}

impl IbbSeq {
    fn accept(&mut self, seq: &str) -> XmppResult<()> {
        let got = if !seq.is_empty() && seq.len() <= 5 && seq.bytes().all(|b| b.is_ascii_digit()) {
            seq.parse::<u16>().ok()
        } else {
            None
        };
        match got {
            Some(g) if g == self.next => {
                self.next = self.next.wrapping_add(1);
                Ok(())
            }
            Some(g) => fail(format!("IBB seq gap: expected {}, got {}", self.next, g)),
            None => fail(format!(
                "IBB seq '{}' is not a 16-bit unsigned integer",
                seq
            )),
        }
    }
}

fn is_nmtoken(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_name_char)
}

fn decode_ibb(cur: &mut Cur) -> XmppResult<JsonValue> {
    let (open, id) = cur.client_set("an IBB open")?;
    expect_el(open, NS_IBB, "open")?;
    let bs = open.req_attr("block-size")?;
    let block: u16 = match bs.parse::<u16>() {
        Ok(b) if b > 0 && bs.bytes().all(|c| c.is_ascii_digit()) => b,
        _ => return fail(format!("invalid IBB block-size '{}'", bs)),
    };
    let sid = open.req_attr("sid")?.to_string();
    if !is_nmtoken(&sid) {
        return fail("IBB sid must be an NMTOKEN");
    }
    match open.attr("stanza") {
        None | Some("iq") => {}
        Some(other) => return fail(format!("IBB stanza='{}' is not supported", other)),
    }
    open.expect_empty()?;
    if cur.server_result(&id)?.is_some() {
        return fail("IBB open result must be empty");
    }
    let mut seq = IbbSeq { next: 0 };
    let mut bytes = Vec::new();
    loop {
        let (el, id) = cur.client_set("IBB data or close")?;
        if el.attr("sid") != Some(sid.as_str()) {
            return fail("IBB packet for an unknown sid");
        }
        if el.is(NS_IBB, "close") {
            el.expect_empty()?;
            if cur.server_result(&id)?.is_some() {
                return fail("IBB close result must be empty");
            }
            break;
        }
        expect_el(el, NS_IBB, "data")?;
        seq.accept(el.req_attr("seq")?)?;
        // XEP-0047 §6 forbids non-alphabet characters; the XML whitespace that the
        // XEP's own Example 6 uses for line wrapping is tolerated.
        let chunk = strict_base64(&el.leaf_text()?, true, "IBB data")?;
        if chunk.len() > usize::from(block) {
            return fail(format!(
                "IBB chunk of {} bytes exceeds block-size {}",
                chunk.len(),
                block
            ));
        }
        bytes.extend_from_slice(&chunk);
        if cur.server_result(&id)?.is_some() {
            return fail("IBB data acknowledgement must be empty");
        }
    }
    cur.finish()?;
    match String::from_utf8(bytes) {
        Ok(text) => parse_json_text(&text, "IBB payload"),
        Err(_) => fail("IBB payload is not UTF-8"),
    }
}

fn decode_pubsub(cur: &mut Cur) -> XmppResult<JsonValue> {
    let (ps, id) = cur.client_set("a pubsub publish")?;
    expect_el(ps, NS_PUBSUB, "pubsub")?;
    let publish = ps.only_child()?;
    expect_el(publish, NS_PUBSUB, "publish")?;
    if publish.attr("node") != Some(APP_NS) {
        return fail(format!("publish node must be '{}'", APP_NS));
    }
    let item = publish.only_child()?;
    expect_el(item, NS_PUBSUB, "item")?;
    let item_id = item.req_attr("id")?.to_string();
    let (_, value) = json_from_container(item.only_child()?, "pubsub item payload")?;
    if let Some(r) = cur.server_result(&id)? {
        expect_el(r, NS_PUBSUB, "pubsub")?;
        let p = r.only_child()?;
        expect_el(p, NS_PUBSUB, "publish")?;
        for i in p.element_only()? {
            if i.attr("id") != Some(item_id.as_str()) {
                return fail("publish result names a different item id");
            }
        }
    }
    let (d, msg) = cur.next("the pubsub event notification")?;
    if d != Dir::S || msg.local != "message" || msg.attr("from") != Some(SERVICE) {
        return fail("expected the pubsub event notification message from the service");
    }
    let to = msg.attr("to").unwrap_or("");
    if to != cur.client_jid && to != bare_jid(cur.client_jid) {
        return fail("event notification addressed to someone else");
    }
    let ev = msg.only_child()?;
    expect_el(ev, NS_PUBSUB_EVENT, "event")?;
    let items = ev.only_child()?;
    expect_el(items, NS_PUBSUB_EVENT, "items")?;
    if items.attr("node") != Some(APP_NS) {
        return fail("event notification for a different node");
    }
    let eitem = items.only_child()?;
    expect_el(eitem, NS_PUBSUB_EVENT, "item")?;
    if eitem.attr("id") != Some(item_id.as_str()) {
        return fail("event notification for a different item id");
    }
    let (_, evalue) = json_from_container(eitem.only_child()?, "event payload")?;
    if evalue != value {
        return fail("event notification payload differs from the published item");
    }
    cur.finish()?;
    Ok(value)
}

#[derive(Debug)]
enum Seg {
    Root,
    Key(String),
    Index(usize),
}

fn unescape_segment(s: &str) -> XmppResult<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).unwrap_or("");
            match u8::from_str_radix(hex, 16) {
                Ok(v) if hex.len() == 2 && hex.bytes().all(|c| c.is_ascii_hexdigit()) => {
                    out.push(v);
                    i += 3;
                }
                _ => return fail(format!("bad %-escape in form field name '{}'", s)),
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| (ERROR_CODE, "form field name is not UTF-8".to_string()))
}

fn parse_var(var: &str) -> XmppResult<Vec<Seg>> {
    let mut segs = Vec::new();
    for (i, s) in var.split('.').enumerate() {
        if i > MAX_JSON_DEPTH + 1 {
            return fail("form field path too deep");
        }
        if let Some(n) = s.strip_prefix('#') {
            if n.is_empty() {
                if i != 0 {
                    return fail(format!("misplaced root segment in '{}'", var));
                }
                segs.push(Seg::Root);
            } else if n.len() <= 9
                && n.bytes().all(|b| b.is_ascii_digit())
                && (n == "0" || !n.starts_with('0'))
                && i > 0
            {
                segs.push(Seg::Index(n.parse().unwrap_or(0)));
            } else {
                return fail(format!("invalid array index segment in '{}'", var));
            }
        } else {
            segs.push(Seg::Key(unescape_segment(s)?));
        }
    }
    Ok(segs)
}

enum Tree {
    Obj(Vec<(String, Tree)>),
    Arr(Vec<(usize, Tree)>),
    Leaf(JsonValue),
}

fn new_container(seg: &Seg) -> XmppResult<Tree> {
    match seg {
        Seg::Key(_) => Ok(Tree::Obj(Vec::new())),
        Seg::Index(_) => Ok(Tree::Arr(Vec::new())),
        Seg::Root => fail("misplaced root segment"),
    }
}

fn tree_insert(node: &mut Tree, segs: &[Seg], v: JsonValue, var: &str) -> XmppResult<()> {
    let Some((seg, rest)) = segs.split_first() else {
        return fail("empty form path");
    };
    let conflict = || fail(format!("form field '{}' conflicts with another field", var));
    let slot: &mut Tree = match (node, seg) {
        (Tree::Obj(m), Seg::Key(k)) => match m.iter().position(|(n, _)| n == k) {
            Some(p) => &mut m[p].1,
            None => {
                let t = match rest.first() {
                    None => Tree::Leaf(JsonValue::Null),
                    Some(s) => new_container(s)?,
                };
                m.push((k.clone(), t));
                match m.last_mut() {
                    Some(last) => {
                        if rest.is_empty() {
                            last.1 = Tree::Leaf(v);
                            return Ok(());
                        }
                        &mut last.1
                    }
                    None => return conflict(),
                }
            }
        },
        (Tree::Arr(a), Seg::Index(i)) => match a.iter().position(|(n, _)| n == i) {
            Some(p) => &mut a[p].1,
            None => {
                let t = match rest.first() {
                    None => Tree::Leaf(JsonValue::Null),
                    Some(s) => new_container(s)?,
                };
                a.push((*i, t));
                match a.last_mut() {
                    Some(last) => {
                        if rest.is_empty() {
                            last.1 = Tree::Leaf(v);
                            return Ok(());
                        }
                        &mut last.1
                    }
                    None => return conflict(),
                }
            }
        },
        _ => return conflict(),
    };
    if rest.is_empty() || matches!(slot, Tree::Leaf(_)) {
        return conflict();
    }
    tree_insert(slot, rest, v, var)
}

fn tree_to_json(t: Tree) -> XmppResult<JsonValue> {
    Ok(match t {
        Tree::Leaf(v) => v,
        Tree::Obj(m) => {
            let mut out = Vec::with_capacity(m.len());
            for (k, v) in m {
                out.push((k, tree_to_json(v)?));
            }
            JsonValue::Object(out)
        }
        Tree::Arr(mut a) => {
            a.sort_by_key(|(i, _)| *i);
            let mut out = Vec::with_capacity(a.len());
            for (pos, (i, v)) in a.into_iter().enumerate() {
                if i != pos {
                    return fail(format!("form array index gap at #{}", pos));
                }
                out.push(tree_to_json(v)?);
            }
            JsonValue::Array(out)
        }
    })
}

/// XEP-0004 submitted form → JSON (see the module documentation for the mapping).
fn decode_form(x: &Element, require_form_type: bool) -> XmppResult<JsonValue> {
    expect_el(x, NS_XDATA, "x")?;
    if x.attr("type") != Some("submit") {
        return fail("data form must be of type 'submit'");
    }
    const ROOT_KEY: &str = "#root";
    let mut tree = Tree::Obj(Vec::new());
    let mut root_mode: Option<bool> = None;
    let mut seen = HashSet::new();
    let mut form_type = false;
    for field in x.element_only()? {
        if !field.is(NS_XDATA, "field") {
            return fail(format!(
                "unexpected element <{}/> in a submitted form",
                field.qname
            ));
        }
        let ty = field.attr("type");
        let Some(var) = field.attr("var") else {
            if ty == Some("fixed") {
                continue;
            }
            return fail("form field lacks 'var' (XEP-0004 §3.2)");
        };
        if !seen.insert(var.to_string()) {
            return fail(format!("duplicate form field '{}'", var));
        }
        let mut values = Vec::new();
        for c in field.element_only()? {
            if c.is(NS_XDATA, "value") {
                values.push(c.leaf_text()?);
            } else if !(c.ns == NS_XDATA
                && matches!(c.local.as_str(), "desc" | "required" | "option"))
                && c.ns == NS_XDATA
            {
                return fail(format!("unexpected <{}/> in form field", c.qname));
            }
        }
        if var == "FORM_TYPE" {
            if values.len() != 1 || values[0] != APP_NS {
                return fail(format!("FORM_TYPE must be '{}'", APP_NS));
            }
            form_type = true;
            continue;
        }
        let single = |values: &[String]| -> XmppResult<String> {
            match values {
                [] => Ok(String::new()),
                [v] => Ok(v.clone()),
                _ => fail(format!(
                    "single-valued form field '{}' has several values",
                    var
                )),
            }
        };
        let value = match ty {
            Some("boolean") => match single(&values)?.as_str() {
                "1" | "true" => JsonValue::Bool(true),
                "0" | "false" | "" => JsonValue::Bool(false),
                other => return fail(format!("invalid boolean '{}' in field '{}'", other, var)),
            },
            Some("list-multi") | Some("jid-multi") => {
                JsonValue::Array(values.into_iter().map(JsonValue::String).collect())
            }
            Some("text-multi") => JsonValue::String(values.join("\n")),
            None | Some("text-single") | Some("text-private") | Some("hidden")
            | Some("jid-single") | Some("list-single") => JsonValue::String(single(&values)?),
            Some(other) => return fail(format!("unknown form field type '{}'", other)),
        };
        let mut segs = parse_var(var)?;
        let is_root = matches!(segs.first(), Some(Seg::Root));
        if *root_mode.get_or_insert(is_root) != is_root {
            return fail("form mixes root-path and member fields");
        }
        if is_root {
            segs[0] = Seg::Key(ROOT_KEY.to_string());
        }
        tree_insert(&mut tree, &segs, value, var)?;
    }
    if require_form_type && !form_type {
        return fail("submitted form lacks the FORM_TYPE field");
    }
    let v = tree_to_json(tree)?;
    if root_mode == Some(true) {
        if let JsonValue::Object(mut m) = v {
            if let Some((_, inner)) = m.pop() {
                return Ok(inner);
            }
        }
        return fail("malformed root-path form");
    }
    Ok(v)
}

fn decode_forms(cur: &mut Cur) -> XmppResult<JsonValue> {
    let (cmd, id) = cur.client_set("an ad-hoc command")?;
    expect_el(cmd, NS_COMMANDS, "command")?;
    if cmd.attr("node") != Some(COMMAND_NODE) || cmd.attr("action") != Some("execute") {
        return fail("expected the execute action on the ingest command (XEP-0050 §3.4)");
    }
    let resp = match cur.server_result(&id)? {
        Some(r) => r,
        None => return fail("command result lacks the <command/> element"),
    };
    expect_el(resp, NS_COMMANDS, "command")?;
    if resp.attr("status") != Some("executing") {
        return fail("command is not executing");
    }
    let session = resp.req_attr("sessionid")?.to_string();
    let (cmd2, id2) = cur.client_set("the form submission")?;
    expect_el(cmd2, NS_COMMANDS, "command")?;
    if cmd2.attr("sessionid") != Some(session.as_str()) || cmd2.attr("node") != Some(COMMAND_NODE) {
        return fail("form submission for a different command session");
    }
    if !matches!(
        cmd2.attr("action"),
        None | Some("complete") | Some("execute")
    ) {
        return fail("form submission must complete the command");
    }
    let x = match cmd2
        .element_only()?
        .into_iter()
        .find(|e| e.is(NS_XDATA, "x"))
    {
        Some(x) => x,
        None => return fail("command submission lacks a data form"),
    };
    let value = decode_form(x, true)?;
    let done = match cur.server_result(&id2)? {
        Some(r) => r,
        None => return fail("command result lacks the <command/> element"),
    };
    expect_el(done, NS_COMMANDS, "command")?;
    if done.attr("status") != Some("completed") || done.attr("sessionid") != Some(session.as_str())
    {
        return fail("command did not complete");
    }
    cur.finish()?;
    Ok(value)
}

fn detect_flavor(payload: Option<&Element>) -> XmppResult<Flavor> {
    let Some(p) = payload else {
        return fail("no application stanza found");
    };
    Ok(match (p.ns.as_str(), p.local.as_str()) {
        (NS_SOAP_ENV, "Envelope") => Flavor::Soap,
        (NS_RPC, "query") => Flavor::JabberRpc,
        (NS_IBB, "open") => Flavor::Ibb,
        (NS_PUBSUB, "pubsub") => Flavor::Pubsub,
        (NS_COMMANDS, "command") => Flavor::Forms,
        (ns, local) => {
            return fail(format!(
                "unknown XMPP flavor: payload <{}/> in '{}'",
                local, ns
            ))
        }
    })
}

/// Decode a transcript produced by [`encode`] back into the payload.
pub fn decode(transcript: &str) -> XmppResult<JsonValue> {
    decode_detailed(transcript).map(|d| d.value)
}

/// Decode and also report the detected flavor and transport.
pub fn decode_detailed(transcript: &str) -> XmppResult<Decoded> {
    if transcript.len() > MAX_TRANSCRIPT_BYTES {
        return fail(format!(
            "payload too large: transcript of {} bytes exceeds {}",
            transcript.len(),
            MAX_TRANSCRIPT_BYTES
        ));
    }
    let head = transcript.trim_start_matches(['\r', '\n']);
    let (session, transport) = if head.starts_with("POST ") {
        (decode_bosh(transcript)?, Transport::Bosh)
    } else if head.starts_with("C: ") {
        decode_stream_transcript(transcript)?
    } else {
        return fail("unknown XMPP transport: expected 'C: ' entries or a BOSH HTTP request");
    };
    let mut cur = Cur {
        st: &session.stanzas,
        i: 0,
        client_jid: &session.client_jid,
        mode: session.mode,
        ids: HashSet::new(),
    };
    let flavor = detect_flavor(cur.peek_client_payload())?;
    let value = match flavor {
        Flavor::Soap => decode_soap(&mut cur)?,
        Flavor::JabberRpc => decode_rpc(&mut cur)?,
        Flavor::Ibb => decode_ibb(&mut cur)?,
        Flavor::Pubsub => decode_pubsub(&mut cur)?,
        Flavor::Forms => decode_forms(&mut cur)?,
    };
    Ok(Decoded {
        value,
        flavor,
        transport,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn j(s: &str) -> JsonValue {
        parse_standard_json(s).expect("test JSON")
    }

    const RICH: &str = r#"{"name":"Mystifier","nested":{"a":[1,2,{"b":null}],"empty":{},"deeper":{"x":{"y":[[1,2],["z"]]}}},"unicode":"héllo – 日本 😀","num":-42,"big":12345678901234,"pi":3.25,"flag":true,"off":false,"nothing":null,"xml":"<>&'\"]]> &amp; &#0;","list":["x","y"],"multi":"line1\nline2\r\nline3\ttab","mixed":[1,"two",true,null]}"#;

    fn samples() -> Vec<JsonValue> {
        [
            RICH,
            "{}",
            "[]",
            r#"[1,"two",[3],{"k":"v"}]"#,
            r#""scalar \"quoted\" <tag>""#,
            "42",
            "null",
            "true",
            r##"{"FORM_TYPE":"x","a.b":"dot","#h":"hash","%":"pct","":"empty","50%":"half"}"##,
            r#"{"emoji":"😀🎉","ctrl":"tab\there"}"#,
        ]
        .iter()
        .map(|s| j(s))
        .collect()
    }

    /// The crate's JSON emitter/parser round trip (soap, pubsub, ibb carry JSON text).
    fn json_text_normal(v: &JsonValue) -> JsonValue {
        j(&emit_standard_json(v))
    }

    /// The documented forms normalisation (module docs, "Type information lost").
    fn forms_normal(v: &JsonValue, top: bool) -> JsonValue {
        match v {
            JsonValue::Object(m) if m.is_empty() => {
                if top {
                    JsonValue::Object(Vec::new())
                } else {
                    JsonValue::String(String::new())
                }
            }
            JsonValue::Object(m) => JsonValue::Object(
                m.iter()
                    .map(|(k, c)| (k.clone(), forms_normal(c, false)))
                    .collect(),
            ),
            JsonValue::Array(items) if items.iter().all(is_scalar) => JsonValue::Array(
                items
                    .iter()
                    .map(|i| JsonValue::String(scalar_text(i)))
                    .collect(),
            ),
            JsonValue::Array(items) => {
                JsonValue::Array(items.iter().map(|i| forms_normal(i, false)).collect())
            }
            JsonValue::Bool(b) => JsonValue::Bool(*b),
            other => JsonValue::String(scalar_text(other)),
        }
    }

    fn expected(v: &JsonValue, flavor: Flavor) -> JsonValue {
        match flavor {
            Flavor::JabberRpc => v.clone(),
            Flavor::Forms => forms_normal(v, true),
            _ => json_text_normal(v),
        }
    }

    #[test]
    fn round_trip_every_flavor_and_transport() {
        for v in samples() {
            for flavor in Flavor::ALL {
                for transport in Transport::ALL {
                    let t = encode(&v, flavor, transport).expect("encode");
                    let d = decode_detailed(&t).unwrap_or_else(|e| {
                        panic!("{:?}/{:?} failed: {:?}\n{}", flavor, transport, e, t)
                    });
                    assert_eq!(
                        d.value,
                        expected(&v, flavor),
                        "{:?}/{:?}",
                        flavor,
                        transport
                    );
                    assert_eq!(d.flavor, flavor);
                    assert_eq!(d.transport, transport);
                }
            }
        }
    }

    #[test]
    fn rpc_preserves_numeric_types_exactly() {
        let v =
            j(r#"[2147483647,-2147483648,2147483648,-9223372036854775808,1.0,-0.5,1e300,1e-7]"#);
        let t = encode(&v, Flavor::JabberRpc, Transport::Tcp).unwrap();
        assert!(t.contains("<int>2147483647</int>"));
        assert!(t.contains("<double>2147483648</double>"));
        assert!(t.contains("<double>1.0</double>"));
        assert_eq!(decode(&t).unwrap(), v);
    }

    #[test]
    fn rpc_non_ascii_strings_use_base64() {
        let v = j(r#"{"k":"日本"}"#);
        let t = encode(&v, Flavor::JabberRpc, Transport::Tcp).unwrap();
        assert!(t.contains(&format!(
            "<base64>{}</base64>",
            base64_encode("日本".as_bytes())
        )));
        assert_eq!(decode(&t).unwrap(), v);
    }

    #[test]
    fn ibb_small_blocks_round_trip_and_number_seq() {
        let v = j(RICH);
        for transport in Transport::ALL {
            let t = encode_with_block_size(&v, Flavor::Ibb, transport, 7).unwrap();
            assert!(t.contains("seq='0'") && t.contains("seq='1'") && t.contains("seq='20'"));
            assert!(t.contains("block-size='7'"));
            assert_eq!(decode(&t).unwrap(), json_text_normal(&v));
        }
        assert!(encode_with_block_size(&v, Flavor::Ibb, Transport::Tcp, 0).is_err());
    }

    #[test]
    fn ibb_seq_wraps_after_65535() {
        // XEP-0047 §2.2: "after value 65535 ... the 'seq' MUST start again at 0".
        let mut s = IbbSeq { next: 0 };
        for n in 0..=65535u32 {
            s.accept(&n.to_string()).unwrap();
        }
        s.accept("0").unwrap();
        s.accept("1").unwrap();
        let e = s.accept("3").unwrap_err();
        assert!(e.1.contains("IBB seq gap: expected 2, got 3"), "{}", e.1);
        assert!(s.accept("65536").is_err());
        assert!(s.accept("-1").is_err());
    }

    #[test]
    fn encoding_is_deterministic() {
        let v = j(RICH);
        for flavor in Flavor::ALL {
            for transport in Transport::ALL {
                assert_eq!(
                    encode(&v, flavor, transport).unwrap(),
                    encode(&v, flavor, transport).unwrap()
                );
            }
        }
    }

    #[test]
    fn params_parse() {
        assert_eq!(Flavor::from_param("").unwrap(), Flavor::Soap);
        assert_eq!(Flavor::from_param("JABBER-RPC").unwrap(), Flavor::JabberRpc);
        assert_eq!(Flavor::from_param("xep-0047").unwrap(), Flavor::Ibb);
        assert_eq!(Transport::from_param("BOSH").unwrap(), Transport::Bosh);
        assert_eq!(
            Transport::from_param("xep-0114").unwrap(),
            Transport::Component
        );
        let e = Flavor::from_param("carrier-pigeon").unwrap_err();
        assert_eq!(e.0, "E-4520");
        assert!(e.1.contains("unknown XMPP flavor"));
        assert!(Transport::from_param("smtp")
            .unwrap_err()
            .1
            .contains("unknown XMPP transport"));
        for f in Flavor::ALL {
            assert_eq!(Flavor::from_param(f.as_str()).unwrap(), f);
        }
        for t in Transport::ALL {
            assert_eq!(Transport::from_param(t.as_str()).unwrap(), t);
        }
    }

    // ------------------------------------------------------------------
    // Well-formedness
    // ------------------------------------------------------------------

    /// Each direction's streams (tcp/component) or each body (bosh), parsed by our parser.
    fn documents(t: &str) -> Vec<(String, bool)> {
        if t.starts_with("POST ") {
            return split_http(t)
                .unwrap()
                .into_iter()
                .map(|b| (b, true))
                .collect();
        }
        let entries = split_entries(t).unwrap();
        let mut docs = Vec::new();
        for dir in [Dir::C, Dir::S] {
            let mut segs: Vec<String> = Vec::new();
            for (d, f) in &entries {
                if *d != dir {
                    continue;
                }
                if f.starts_with("<?xml") {
                    segs.push(String::new());
                } else {
                    segs.last_mut().unwrap().push('\n');
                }
                segs.last_mut().unwrap().push_str(f);
            }
            let n = segs.len();
            for (i, s) in segs.into_iter().enumerate() {
                docs.push((s, i + 1 == n));
            }
        }
        docs
    }

    #[test]
    fn every_document_is_well_formed_for_our_parser() {
        for v in samples() {
            for flavor in Flavor::ALL {
                for transport in Transport::ALL {
                    let t = encode(&v, flavor, transport).unwrap();
                    for (doc, closed) in documents(&t) {
                        let d = parse_xml(&doc, !closed).unwrap();
                        assert_eq!(d.closed_at.is_some(), closed);
                        if !closed {
                            // An abandoned (restarted) stream becomes a complete
                            // document once its end tag is appended.
                            parse_xml(&format!("{}</stream:stream>", doc), false).unwrap();
                        }
                    }
                }
            }
        }
    }

    const PY_CHECK: &str = r#"
import re, sys
import xml.etree.ElementTree as ET
t = sys.stdin.buffer.read()
n = 0
if t.startswith(b'POST '):
    pos = 0
    while True:
        while pos < len(t) and t[pos] in b'\r\n':
            pos += 1
        if pos >= len(t):
            break
        h = t.index(b'\r\n\r\n', pos)
        head = t[pos:h].decode('ascii')
        ln = int(re.search(r'(?im)^content-length:[ \t]*(\d+)[ \t]*$', head).group(1))
        body = t[h + 4:h + 4 + ln]
        assert len(body) == ln
        root = ET.fromstring(body)
        assert root.tag == '{http://jabber.org/protocol/httpbind}body', root.tag
        pos = h + 4 + ln
        n += 1
else:
    entries = []
    for line in t.decode('utf-8').split('\n'):
        if line.startswith('C: ') or line.startswith('S: '):
            entries.append([line[0], line[3:]])
        elif line.startswith(' '):
            entries[-1][1] += '\n' + line
    for d in 'CS':
        segs = []
        for dd, f in entries:
            if dd != d:
                continue
            if f.startswith('<?xml'):
                segs.append([])
            segs[-1].append(f)
        for i, s in enumerate(segs):
            doc = '\n'.join(s)
            if i < len(segs) - 1:
                doc += '</stream:stream>'
            root = ET.fromstring(doc.encode('utf-8'))
            assert root.tag == '{http://etherx.jabber.org/streams}stream', root.tag
            n += 1
print(n)
"#;

    fn python_parses(t: &str) -> Option<bool> {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("python3")
            .args(["-I", "-c", PY_CHECK])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        child.stdin.take()?.write_all(t.as_bytes()).ok()?;
        let out = child.wait_with_output().ok()?;
        if !out.status.success() {
            eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        }
        Some(out.status.success())
    }

    #[test]
    fn every_document_is_well_formed_for_python_expat() {
        if python_parses("POST ").is_none() {
            eprintln!("python3 not available; skipping independent well-formedness check");
            return;
        }
        for v in [j(RICH), j("[]"), j(r#""<&>""#)] {
            for flavor in Flavor::ALL {
                for transport in Transport::ALL {
                    let t = encode(&v, flavor, transport).unwrap();
                    assert_eq!(
                        python_parses(&t),
                        Some(true),
                        "{:?}/{:?}:\n{}",
                        flavor,
                        transport,
                        t
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Specification examples
    // ------------------------------------------------------------------

    #[test]
    fn xep0114_handshake_algorithm() {
        // XEP-0114 §3 step list: SHA1(concat(sid, password)), hex, lowercase. The XEP's
        // Example 3 digest cannot be reproduced because the example never states its
        // secret; instead "ab" ‖ "c" must give the FIPS 180-1 Appendix A digest of "abc".
        assert_eq!(
            component_handshake("ab", "c"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let h = component_handshake("3BF96D32", FAKE_SECRET);
        assert_eq!(h.len(), 40);
        assert!(h
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        // The component transcript uses the XEP-0114 Example 1/2 header shapes.
        let t = encode(&j("{}"), Flavor::Soap, Transport::Component).unwrap();
        assert!(t.contains("<stream:stream xmlns='jabber:component:accept' xmlns:stream='http://etherx.jabber.org/streams' to='gateway.enterprise.example'>"));
        assert!(t.contains("S: <handshake/>"));
    }

    #[test]
    fn xep0047_examples() {
        // XEP-0047 §2.1 Example 1 (initiator requests session), verbatim.
        let open = parse_element(
            "<iq from='romeo@montague.net/orchard'\n    id='jn3h8g65'\n    to='juliet@capulet.com/balcony'\n    type='set'>\n  <open xmlns='http://jabber.org/protocol/ibb'\n        block-size='4096'\n        sid='i781hf64'\n        stanza='iq'/>\n</iq>",
            "XEP-0047 Example 1",
        )
        .unwrap();
        let o = open.only_child().unwrap();
        assert!(o.is(NS_IBB, "open"));
        assert_eq!(o.attr("block-size"), Some("4096"));
        assert_eq!(o.attr("sid"), Some("i781hf64"));
        assert_eq!(o.attr("stanza"), Some("iq"));
        // XEP-0047 §2.2 Example 6 (sending data in an IQ stanza), verbatim.
        let data = parse_element(
            "<iq from='romeo@montague.net/orchard'\n    id='kr91n475'\n    to='juliet@capulet.com/balcony'\n    type='set'>\n  <data xmlns='http://jabber.org/protocol/ibb' seq='0' sid='i781hf64'>\n    qANQR1DBwU4DX7jmYZnncmUQB/9KuKBddzQH+tZ1ZywKK0yHKnq57kWq+RFtQdCJ\n    WpdWpR0uQsuJe7+vh3NWn59/gTc5MDlX8dS9p0ovStmNcyLhxVgmqS8ZKhsblVeu\n    IpQ0JgavABqibJolc3BKrVtVV1igKiX/N7Pi8RtY1K18toaMDhdEfhBRzO/XB0+P\n    AQhYlRjNacGcslkhXqNjK5Va4tuOAPy2n1Q8UUrHbUd0g+xJ9Bm0G0LZXyvCWyKH\n    kuNEHFQiLuCY6Iv0myq6iX6tjuHehZlFSh80b5BVV9tNLwNR5Eqz1klxMhoghJOA\n  </data>\n</iq>",
            "XEP-0047 Example 6",
        )
        .unwrap();
        let d = data.only_child().unwrap();
        assert!(d.is(NS_IBB, "data"));
        let mut seq = IbbSeq { next: 0 };
        seq.accept(d.attr("seq").unwrap()).unwrap();
        let bytes = strict_base64(&d.leaf_text().unwrap(), true, "example").unwrap();
        assert_eq!(bytes.len(), 240); // 5 lines × 64 chars, no padding
                                      // §6: pad characters other than at the end must be rejected.
        assert!(strict_base64("=AAA", false, "x").is_err());
        assert!(strict_base64("BBBB=CCC", false, "x").is_err());
        assert!(strict_base64("QQ==", false, "x").is_ok());
        assert!(strict_base64("QQ ==", false, "x").is_err());
        // Our transcript uses the same open/data/close shapes.
        let t = encode(&j("[1]"), Flavor::Ibb, Transport::Tcp).unwrap();
        assert!(t.contains("<open xmlns='http://jabber.org/protocol/ibb' block-size='4096' sid='"));
        assert!(t.contains("stanza='iq'/>"));
        assert!(t.contains("<data xmlns='http://jabber.org/protocol/ibb' seq='0' sid='"));
        assert!(t.contains("<close xmlns='http://jabber.org/protocol/ibb' sid='"));
    }

    #[test]
    fn xep0206_session_examples() {
        // XEP-0206 §3 "Requesting a session with a version attribute", body verbatim.
        let req = parse_element(
            "<body content='text/xml; charset=utf-8'\n      from='user@example.com'\n      hold='1'\n      rid='1573741820'\n      to='example.com'\n      route='xmpp:example.com:9999'\n      wait='60'\n      xml:lang='en'\n      xmpp:version='1.0'\n      xmlns='http://jabber.org/protocol/httpbind'\n      xmlns:xmpp='urn:xmpp:xbosh'/>",
            "XEP-0206 session request",
        )
        .unwrap();
        assert_eq!(
            validate_session_request(&req, "example.com").unwrap(),
            1573741820
        );
        // XEP-0206 §4 "Session creation response with stream features", body verbatim.
        let res = parse_element(
            "<body wait='60'\n      inactivity='30'\n      polling='5'\n      requests='2'\n      hold='1'\n      from='example.com'\n      accept='deflate,gzip'\n      sid='SomeSID'\n      charsets='ISO_8859-1 ISO-2022-JP'\n      xmpp:restartlogic='true'\n      xmpp:version='1.0'\n      authid='ServerStreamID'\n      xmlns='http://jabber.org/protocol/httpbind'\n      xmlns:xmpp='urn:xmpp:xbosh'\n      xmlns:stream='http://etherx.jabber.org/streams'>\n  <stream:features>\n    <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>\n      <mechanism>SCRAM-SHA-1</mechanism>\n      <mechanism>PLAIN</mechanism>\n    </mechanisms>\n  </stream:features>\n</body>",
            "XEP-0206 session response",
        )
        .unwrap();
        assert_eq!(validate_session_response(&res).unwrap(), "SomeSID");
        // Our own session request carries the XEP-0124 §7.1 / XEP-0206 attributes and a
        // strictly incrementing rid.
        let t = encode(&j("{}"), Flavor::Pubsub, Transport::Bosh).unwrap();
        let bodies = split_http(&t).unwrap();
        let first = parse_element(&bodies[0], "b").unwrap();
        for a in ["content", "hold", "rid", "to", "ver", "wait"] {
            assert!(first.attr(a).is_some(), "{}", a);
        }
        assert_eq!(first.attr_ns(NS_XML, "lang"), Some("en"));
        assert_eq!(first.attr_ns(NS_XBOSH, "version"), Some("1.0"));
        let rids: Vec<u64> = bodies
            .iter()
            .step_by(2)
            .map(|b| {
                parse_element(b, "b")
                    .unwrap()
                    .attr("rid")
                    .unwrap()
                    .parse()
                    .unwrap()
            })
            .collect();
        assert!(rids.windows(2).all(|w| w[1] == w[0] + 1));
        let restart = parse_element(&bodies[4], "b").unwrap();
        assert_eq!(restart.attr_ns(NS_XBOSH, "restart"), Some("true"));
    }

    #[test]
    fn xep0009_examples() {
        // XEP-0009 §3 "A typical request" and "A typical response", verbatim.
        let req = parse_element(
            "<iq type='set'\n    from='requester@company-b.com/jrpc-client'\n    to='responder@company-a.com/jrpc-server'\n    id='rpc1'>\n  <query xmlns='jabber:iq:rpc'>\n    <methodCall>\n      <methodName>examples.getStateName</methodName>\n      <params>\n        <param>\n          <value><i4>6</i4></value>\n        </param>\n      </params>\n    </methodCall>\n  </query>\n</iq>",
            "XEP-0009 request",
        )
        .unwrap();
        let call = rpc_child(req.only_child().unwrap(), "methodCall").unwrap();
        let params = call.element_only().unwrap()[1];
        let v = rpc_decode_value(rpc_child(params, "param").unwrap().only_child().unwrap());
        assert_eq!(v.unwrap(), JsonValue::Int(6));
        let res = parse_element(
            "<iq type='result'\n    from='responder@company-a.com/jrpc-server'\n    to='requester@company-b.com/jrpc-client'\n    id='rpc1'>\n  <query xmlns='jabber:iq:rpc'>\n    <methodResponse>\n      <params>\n        <param>\n          <value><string>Colorado</string></value>\n        </param>\n      </params>\n    </methodResponse>\n  </query>\n</iq>",
            "XEP-0009 response",
        )
        .unwrap();
        let mr = rpc_child(res.only_child().unwrap(), "methodResponse").unwrap();
        let p = rpc_child(rpc_child(mr, "params").unwrap(), "param").unwrap();
        assert_eq!(
            rpc_decode_value(p.only_child().unwrap()).unwrap(),
            JsonValue::String("Colorado".into())
        );
    }

    #[test]
    fn xep0335_and_xep0060_examples() {
        // XEP-0335 §3 "JSON as a pubsub item payload" (a XEP-0060 §7.1.2.1 event), verbatim.
        let msg = parse_element(
            "<message from='pubsub.shakespeare.lit' to='francisco@denmark.lit' id='foo'>\n     <event xmlns='http://jabber.org/protocol/pubsub#event'>\n       <items node='princely_musings'>\n         <item id='ae890ac52d0df67ed7cfdf51b644e901'>\n           <json xmlns=\"urn:xmpp:json:0\">\n           { \"name\": \"romeo\", \"age\": \"421\", \"status\": \"single\" }\n           </json>\n         </item>\n       </items>\n     </event>\n   </message>",
            "XEP-0335 example",
        )
        .unwrap();
        let ev = msg.only_child().unwrap();
        assert!(ev.is(NS_PUBSUB_EVENT, "event"));
        let item = ev.only_child().unwrap().only_child().unwrap();
        let (_, v) = json_from_container(item.only_child().unwrap(), "x").unwrap();
        assert_eq!(v, j(r#"{"name":"romeo","age":"421","status":"single"}"#));
    }

    #[test]
    fn rfc6120_examples() {
        // RFC 6120 §9.1.3 steps 15-16 (resource binding), verbatim apart from the "C:"/"S:"
        // prefixes.
        let req = parse_element(
            "<iq id='yhc13a95' type='set'>\n        <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\n          <resource>balcony</resource>\n        </bind>\n      </iq>",
            "RFC 6120 step 15",
        );
        let res = parse_element(
            "<iq id='yhc13a95' type='result'>\n        <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\n          <jid>\n            juliet@im.example.com/balcony\n          </jid>\n        </bind>\n      </iq>",
            "RFC 6120 step 16",
        );
        // Parsed standalone these have no default namespace; wrap them like a stream does.
        assert!(req.is_ok() && res.is_ok());
        let wrap = |s: &str| {
            let doc = format!(
                "<stream:stream xmlns='jabber:client' xmlns:stream='{}'>{}</stream:stream>",
                NS_STREAM, s
            );
            let mut d = parse_xml(&doc, false).unwrap();
            match d.root.children.pop() {
                Some(Node::El(e)) => e,
                _ => panic!(),
            }
        };
        let req = wrap("<iq id='yhc13a95' type='set'>\n        <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\n          <resource>balcony</resource>\n        </bind>\n      </iq>");
        let res = wrap("<iq id='yhc13a95' type='result'>\n        <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\n          <jid>\n            juliet@im.example.com/balcony\n          </jid>\n        </bind>\n      </iq>");
        assert_eq!(
            validate_bind(&req, &res, NS_CLIENT, "juliet@im.example.com").unwrap(),
            "juliet@im.example.com/balcony"
        );
        // RFC 6120 §9.1.2 step 8 stream features.
        let f = wrap("<stream:features>\n        <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>\n          <mechanism>SCRAM-SHA-1-PLUS</mechanism>\n          <mechanism>SCRAM-SHA-1</mechanism>\n          <mechanism>PLAIN</mechanism>\n        </mechanisms>\n      </stream:features>");
        validate_mechanisms(&f).unwrap();
        // RFC 6120 §9.1.1 step 1 client stream header, as the first entry of a transcript.
        let header = "<stream:stream\n        from='juliet@im.example.com'\n        to='im.example.com'\n        version='1.0'\n        xml:lang='en'\n        xmlns='jabber:client'\n        xmlns:stream='http://etherx.jabber.org/streams'>";
        let d = parse_xml(header, true).unwrap();
        assert!(d.root.is(NS_STREAM, "stream") && d.root.declares("", NS_CLIENT));
    }

    #[test]
    fn xep0050_xep0004_example_form() {
        // XEP-0050 §3.4 "Execute command request (stage 2)" submit form, verbatim.
        let iq = parse_element(
            "<iq type='set' to='responder@domain' id='exec2'>\n  <command xmlns='http://jabber.org/protocol/commands'\n           sessionid='config:20020923T213616Z-700'\n           node='config'>\n    <x xmlns='jabber:x:data' type='submit'>\n      <field var='service'>\n        <value>httpd</value>\n      </field>\n    </x>\n  </command>\n</iq>",
            "XEP-0050 example",
        )
        .unwrap();
        let x = iq.only_child().unwrap().only_child().unwrap();
        assert_eq!(decode_form(x, false).unwrap(), j(r#"{"service":"httpd"}"#));
        // XEP-0004 §3.3: boolean accepts both lexical styles.
        let x = parse_element(
            "<x xmlns='jabber:x:data' type='submit'><field type='boolean' var='a'><value>true</value></field><field type='boolean' var='b'><value>0</value></field></x>",
            "x",
        )
        .unwrap();
        assert_eq!(
            decode_form(&x, false).unwrap(),
            j(r#"{"a":true,"b":false}"#)
        );
    }

    #[test]
    fn xep0072_example_envelope() {
        // XEP-0072 §2.1: "Each <iq/> stanza of type 'set' MUST contain a SOAP envelope as
        // the first-level child element" — checked on the start of Example 1.
        let iq = parse_element(
            "<iq from='requester@example.com/soap-client'\n    id='soap1'\n    to='responder@example.com/soap-server'\n    type='set'>\n  <env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\">\n    <env:Body>\n      <q:lodging xmlns:q=\"http://travelcompany.example.org/reservation/hotels\">\n        <q:preference>none</q:preference>\n      </q:lodging>\n    </env:Body>\n  </env:Envelope>\n</iq>",
            "XEP-0072 example (abridged body)",
        )
        .unwrap();
        let env = iq.only_child().unwrap();
        assert!(env.is(NS_SOAP_ENV, "Envelope"));
        let t = encode(&j("{}"), Flavor::Soap, Transport::Tcp).unwrap();
        assert!(t.contains("<env:Envelope xmlns:env='http://www.w3.org/2003/05/soap-envelope'>"));
    }

    // ------------------------------------------------------------------
    // Rejections
    // ------------------------------------------------------------------

    fn err_of(t: &str) -> String {
        let e = decode(t).expect_err("decode must fail");
        assert_eq!(e.0, "E-4520");
        e.1
    }

    #[test]
    fn rejects_doctype_entities_comments_and_pis() {
        let t = encode(&j(r#"{"a":"b"}"#), Flavor::Soap, Transport::Tcp).unwrap();
        let first_s =
            t.find("S: <?xml version='1.0'?>").unwrap() + "S: <?xml version='1.0'?>".len();
        let with_dtd = format!(
            "{}<!DOCTYPE lol [<!ENTITY lol \"lol\">]>{}",
            &t[..first_s],
            &t[first_s..]
        );
        assert!(err_of(&with_dtd).contains("DTD"), "{}", err_of(&with_dtd));
        let with_entity = t.replacen("ACCEPTED", "&lol;", 1);
        assert!(err_of(&with_entity).contains("entity reference '&lol;'"));
        let with_comment = t.replacen("<env:Body>", "<env:Body><!-- hi -->", 1);
        assert!(err_of(&with_comment).contains("comments"));
        let with_pi = t.replacen("<env:Body>", "<env:Body><?php evil?>", 1);
        assert!(err_of(&with_pi).contains("processing instructions"));
        // Same through BOSH.
        let b = encode(&j("{}"), Flavor::Soap, Transport::Bosh).unwrap();
        let dtd = "<!DOCTYPE body [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>";
        let bodies = split_http(&b).unwrap();
        let old = format!("Content-Length: {}\r\n\r\n{}", bodies[0].len(), bodies[0]);
        let new = format!(
            "Content-Length: {}\r\n\r\n{}{}",
            bodies[0].len() + dtd.len(),
            dtd,
            bodies[0]
        );
        let bad = b.replacen(&old, &new, 1);
        assert_ne!(bad, b);
        let msg = err_of(&bad);
        assert!(msg.contains("DTD"), "{}", msg);
        // A Content-Length that disagrees with the body is caught by the framing.
        let unframed = b.replacen("\r\n\r\n<body", &format!("\r\n\r\n{}<body", dtd), 1);
        assert!(decode(&unframed).is_err());
    }

    #[test]
    fn rejects_truncation_anywhere() {
        let v = j(RICH);
        for flavor in Flavor::ALL {
            for transport in Transport::ALL {
                let t = encode(&v, flavor, transport).unwrap();
                let mut cut = t.len() / 2;
                while !t.is_char_boundary(cut) {
                    cut -= 1;
                }
                assert!(decode(&t[..cut]).is_err());
                // Drop the final closing entry / message.
                let trimmed = t.trim_end();
                let last = trimmed.rfind("\n").unwrap();
                assert!(
                    decode(&trimmed[..last]).is_err(),
                    "{:?}/{:?}",
                    flavor,
                    transport
                );
            }
        }
        let t = encode(&v, Flavor::Soap, Transport::Tcp).unwrap();
        let no_close = t.trim_end().trim_end_matches("S: </stream:stream>");
        assert!(err_of(no_close).contains("truncated"));
    }

    #[test]
    fn rejects_ibb_seq_gap_and_bad_base64() {
        let v = j(RICH);
        let t = encode_with_block_size(&v, Flavor::Ibb, Transport::Tcp, 16).unwrap();
        let gap = t.replacen("seq='1' ", "seq='2' ", 1);
        assert!(err_of(&gap).contains("IBB seq gap: expected 1, got 2"));
        let pos = t.find("seq='0' sid='").unwrap();
        let gt = pos + t[pos..].find('>').unwrap() + 1;
        let bad = format!("{}*{}", &t[..gt], &t[gt + 1..]);
        assert!(err_of(&bad).contains("bad base64"));
        let big = t.replacen("block-size='16'", "block-size='4'", 1);
        assert!(err_of(&big).contains("exceeds block-size"));
    }

    #[test]
    fn rejects_rid_regression_and_wrong_sid() {
        let t = encode(&j("{}"), Flavor::Soap, Transport::Bosh).unwrap();
        let bodies = split_http(&t).unwrap();
        let rid0: u64 = parse_element(&bodies[0], "b")
            .unwrap()
            .attr("rid")
            .unwrap()
            .parse()
            .unwrap();
        let bad = t.replacen(
            &format!("rid='{}'", rid0 + 2),
            &format!("rid='{}'", rid0 + 1),
            1,
        );
        assert!(err_of(&bad).contains("rid out of order"));
        let sid = parse_element(&bodies[1], "b")
            .unwrap()
            .attr("sid")
            .unwrap()
            .to_string();
        let mut other = sid.clone().into_bytes();
        other[0] = if other[0] == b'a' { b'b' } else { b'a' };
        let bad = t.replace(
            &format!("sid='{}' xmlns", sid),
            &format!("sid='{}' xmlns", String::from_utf8(other).unwrap()),
        );
        assert!(err_of(&bad).contains("sid"));
        let bad_len = t.replacen("Content-Length: ", "Content-Length: 1", 1);
        assert!(decode(&bad_len).is_err());
    }

    #[test]
    fn rejects_bad_handshake_and_digest() {
        let t = encode(&j("[1]"), Flavor::Soap, Transport::Component).unwrap();
        let pos = t.find("<handshake>").unwrap() + "<handshake>".len();
        let c = if &t[pos..pos + 1] == "0" { "1" } else { "0" };
        let bad = format!("{}{}{}", &t[..pos], c, &t[pos + 1..]);
        assert!(err_of(&bad).contains("handshake digest mismatch"));
        let t = encode(&j("[1]"), Flavor::Soap, Transport::Tcp).unwrap();
        let bad = t.replacen("[1]</json>", "[2]</json>", 1);
        assert!(err_of(&bad).contains("digest"));
        let bad = t.replacen(
            "<iq id='soap-",
            "<iq id='x' to='a' type='set'/><iq id='soap-",
            1,
        );
        assert!(decode(&bad).is_err());
    }

    #[test]
    fn rejects_unknown_formats_and_large_payloads() {
        assert!(err_of("hello").contains("unknown XMPP transport"));
        assert!(err_of("").contains("unknown XMPP transport"));
        let big = JsonValue::String("x".repeat(MAX_PAYLOAD_BYTES + 1));
        let e = encode(&big, Flavor::Soap, Transport::Tcp).unwrap_err();
        assert!(e.1.contains("payload too large"));
        let huge = "C: ".to_string() + &" ".repeat(MAX_TRANSCRIPT_BYTES);
        assert!(err_of(&huge).contains("payload too large"));
        let mut deep = JsonValue::Null;
        for _ in 0..(MAX_JSON_DEPTH + 1) {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(encode(&deep, Flavor::JabberRpc, Transport::Tcp).is_err());
        let t = encode(&j("[[[1]]]"), Flavor::Soap, Transport::Tcp).unwrap();
        let nested = "[".repeat(5000) + &"]".repeat(5000);
        let bad = t.replacen("[[[1]]]", &nested, 1);
        assert!(err_of(&bad).contains("nesting"));
    }

    #[test]
    fn unrepresentable_characters() {
        let v = j(r#"{"a":"bell\u0007\u0000","\u0001k":1}"#);
        for t in Transport::ALL {
            let s = encode(&v, Flavor::Soap, t).unwrap();
            assert_eq!(decode(&s).unwrap(), v);
            let r = encode(&j(r#"{"a":"bell\u0007"}"#), Flavor::JabberRpc, t).unwrap();
            assert_eq!(decode(&r).unwrap(), j(r#"{"a":"bell\u0007"}"#));
        }
        assert!(encode(&v, Flavor::Forms, Transport::Tcp)
            .unwrap_err()
            .1
            .contains("XML 1.0"));
        assert!(encode(&v, Flavor::JabberRpc, Transport::Tcp).is_err());
    }

    #[test]
    fn parser_rejections() {
        let bad = [
            ("<a><b></a>", "does not match"),
            ("<p:a/>", "unbound namespace prefix"),
            ("<a x='1' x='2'/>", "duplicate attribute"),
            (
                "<a xmlns:p='u' xmlns:q='u' p:x='1' q:x='2'/>",
                "duplicate expanded",
            ),
            ("<a>]]></a>", "']]>'"),
            ("<a>&#0;</a>", "invalid character"),
            ("<a>&#xD800;</a>", "invalid character"),
            ("<a>&#x110000;</a>", "invalid character"),
            ("<a>&#xFFFE;</a>", "invalid character"),
            ("<a>\u{1}</a>", "invalid character"),
            ("<?xml version='1.0' standalone='yes'?><a/>", "standalone"),
            ("<?xml version='1.1'?><a/>", "version"),
            ("<a/><b/>", "after the root"),
            ("text<a/>", "before the root"),
            ("<a b='<'/>", "'<' in attribute"),
            ("<a xmlns:xml='urn:x'/>", "reserved"),
            ("<a xmlns:p=''/>", "empty URI"),
            ("<a:b:c/>", "qualified name"),
            ("<a", "truncated"),
        ];
        for (doc, want) in bad {
            let e = parse_xml(doc, false).expect_err(doc);
            assert!(e.msg.contains(want), "{}: {}", doc, e.msg);
        }
        let deep = "<a>".repeat(MAX_XML_DEPTH + 1);
        assert!(parse_xml(&deep, true).unwrap_err().msg.contains("nesting"));
        // End-of-line and attribute-value normalisation (XML 1.0 §2.11, §3.3.3).
        let d = parse_xml("<a b='x\ty\r\nz'>1\r\n2\r3&#xD;</a>", false).unwrap();
        assert_eq!(d.root.attr("b"), Some("x y z"));
        assert_eq!(d.root.leaf_text().unwrap(), "1\n2\n3\r");
        let d = parse_xml("<a><![CDATA[<&>]]></a>", false).unwrap();
        assert_eq!(d.root.leaf_text().unwrap(), "<&>");
    }

    // ------------------------------------------------------------------
    // Fuzzing: decode must never panic.
    // ------------------------------------------------------------------

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            if n == 0 {
                0
            } else {
                (self.next() % n as u64) as usize
            }
        }
    }

    #[test]
    fn fuzz_decode_never_panics() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let tokens = [
            "<",
            ">",
            "&",
            "&#0;",
            "&amp;",
            "]]>",
            "<!DOCTYPE",
            "<!--",
            "<?x?>",
            "\r\n",
            "\n",
            "C: ",
            "S: ",
            "'",
            "\"",
            "</stream:stream>",
            "<stream:stream>",
            "=",
            "%",
            "#",
            "seq='9'",
            "rid='1'",
            "Content-Length: 99999999\r\n",
            "😀",
            "\u{0}",
        ];
        let mut bases = Vec::new();
        for flavor in Flavor::ALL {
            for transport in Transport::ALL {
                bases.push(encode_with_block_size(&j(RICH), flavor, transport, 64).unwrap());
                bases.push(encode(&j("[1,{}]"), flavor, transport).unwrap());
            }
        }
        for i in 0..4000 {
            let base = &bases[i % bases.len()];
            let mut b = base.clone().into_bytes();
            for _ in 0..(1 + rng.below(3)) {
                match rng.below(5) {
                    0 => {
                        let n = rng.below(b.len());
                        b.truncate(n);
                    }
                    1 => {
                        if !b.is_empty() {
                            let p = rng.below(b.len());
                            b[p] ^= 1 << rng.below(8);
                        }
                    }
                    2 => {
                        let a = rng.below(b.len());
                        let len = rng.below(64).min(b.len() - a);
                        let chunk = b[a..a + len].to_vec();
                        let at = rng.below(b.len());
                        b.splice(at..at, chunk);
                    }
                    3 => {
                        let tok = tokens[rng.below(tokens.len())].as_bytes().to_vec();
                        let at = rng.below(b.len());
                        b.splice(at..at, tok);
                    }
                    _ => {
                        let a = rng.below(b.len());
                        let len = rng.below(32).min(b.len() - a);
                        b.drain(a..a + len);
                    }
                }
            }
            let s = String::from_utf8_lossy(&b);
            let _ = decode(&s);
        }
        for _ in 0..500 {
            let len = rng.below(300);
            let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let s = String::from_utf8_lossy(&bytes);
            let _ = decode(&s);
            let _ = decode(&format!("C: {}", s));
            let _ = decode(&format!("POST {}", s));
            let _ = parse_xml(&s, true);
        }
    }
}

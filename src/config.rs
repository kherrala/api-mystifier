use std::fmt;
use std::net::SocketAddr;

/// Wire character encoding dialect enforced by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingMode {
    /// Stacked UTF-8 BOM + ASCII preamble + UTF-16LE BOM + UTF-16LE body (responses use UTF-16BE).
    StackedUtf16,
    /// Stacked UTF-8 BOM + ASCII preamble + RFC 2152 UTF-7 body.
    Utf7,
    /// Stacked UTF-8 BOM + ASCII preamble + IBM Code Page 037 (EBCDIC) body.
    Ebcdic037,
    /// Stacked UTF-8 BOM + ASCII preamble + UTF-32BE BOM + UTF-32BE body.
    Utf32Be,
    /// Even lines in UTF-16LE (with per-line BOM and CRLF), odd lines in ISO-8859-1 (with LF).
    MixedLineAlternating,
    /// Rotates required encoding every minute based on UTC minute % 4.
    TemporalRotation,
}

impl EncodingMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "stacked-utf16" | "utf16" => Ok(Self::StackedUtf16),
            "utf7" | "utf-7" => Ok(Self::Utf7),
            "ebcdic" | "ebcdic-037" | "ibm037" => Ok(Self::Ebcdic037),
            "utf32" | "utf32be" | "utf-32be" => Ok(Self::Utf32Be),
            "mixed" | "mixed-line" | "alternating" => Ok(Self::MixedLineAlternating),
            "temporal" | "rotate" => Ok(Self::TemporalRotation),
            _ => Err(format!(
                "Unknown encoding mode '{}'. Expected one of: stacked-utf16, utf7, ebcdic-037, utf32be, mixed-line, temporal",
                s
            )),
        }
    }

    pub fn canonical_name(&self) -> &'static str {
        match self {
            Self::StackedUtf16 => "STACKED-UTF16LE",
            Self::Utf7 => "RFC2152-UTF7",
            Self::Ebcdic037 => "IBM-EBCDIC-037",
            Self::Utf32Be => "UTF-32BE-ENTERPRISE",
            Self::MixedLineAlternating => "ALTERNATING-UTF16LE-LATIN1",
            Self::TemporalRotation => "TEMPORAL-ROTATION",
        }
    }

    pub fn expected_charset_param(&self) -> &'static str {
        match self {
            Self::StackedUtf16 => "x-stacked-utf16",
            Self::Utf7 => "utf-7",
            Self::Ebcdic037 => "ibm037",
            Self::Utf32Be => "utf-32be",
            Self::MixedLineAlternating => "x-mixed-alternating",
            Self::TemporalRotation => "x-temporal",
        }
    }
}

impl fmt::Display for EncodingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

/// Transport-level HTTP HMAC Signature verification header mode.
/// Legacy request-middleware runtimes that can run alongside (after) the APL middleware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyRuntime {
    /// Perl 5.005_03 inside PHP 4.4.9 via PECL (`--perl-middleware`, E-46xx).
    Perl,
    /// VBScript / Classic ASP 3.0 (`--vbscript-middleware`, E-4710).
    VbScript,
    /// ABAP R/3 4.6C (`--abap-middleware`, E-4720).
    Abap,
    /// Allaire ColdFusion 4.5 CFML (`--cfml-middleware`, E-4730).
    Cfml,
}

impl LegacyRuntime {
    pub const ALL: [LegacyRuntime; 4] = [Self::Perl, Self::VbScript, Self::Abap, Self::Cfml];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Perl => "PERL-PECL",
            Self::VbScript => "VBSCRIPT",
            Self::Abap => "ABAP",
            Self::Cfml => "CFML",
        }
    }

    /// The `/cgi-bin/` sandbox endpoint serving this runtime.
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Perl => "/cgi-bin/middleware.pl",
            Self::VbScript => "/cgi-bin/middleware.asp",
            Self::Abap => "/cgi-bin/middleware.abap",
            Self::Cfml => "/cgi-bin/middleware.cfm",
        }
    }

    pub fn from_endpoint(path: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.endpoint() == path)
    }

    /// The CLI flag that installs a script for this runtime.
    pub fn cli_flag(self) -> &'static str {
        match self {
            Self::Perl => "--perl-middleware",
            Self::VbScript => "--vbscript-middleware",
            Self::Abap => "--abap-middleware",
            Self::Cfml => "--cfml-middleware",
        }
    }

    pub fn from_cli_flag(flag: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.cli_flag() == flag)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacHeaderMode {
    Disabled,
    LegacyDoubleMac,
    SplitHeaderMac,
    CustomHeaderHmac,
}

impl HmacHeaderMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            "legacy" | "double-mac" | "legacy-double-mac" => Ok(Self::LegacyDoubleMac),
            "split" | "split-header" | "split-header-mac" => Ok(Self::SplitHeaderMac),
            "custom" | "custom-header" | "custom-header-hmac" => Ok(Self::CustomHeaderHmac),
            _ => Err(format!(
                "Unknown HMAC header mode '{}'. Expected: disabled, legacy-double-mac, split-header-mac, custom-header-hmac",
                s
            )),
        }
    }
}

impl fmt::Display for HmacHeaderMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("DISABLED"),
            Self::LegacyDoubleMac => f.write_str("LEGACY-DOUBLE-MAC (X-Enterprise-Hmac-Signature)"),
            Self::SplitHeaderMac => {
                f.write_str("SPLIT-HEADER-MAC (X-Auth-Mac-Left + X-Auth-Mac-Right)")
            }
            Self::CustomHeaderHmac => f.write_str("CUSTOM-HEADER-HMAC"),
        }
    }
}

/// Algorithm option for `HmacHeaderMode::CustomHeaderHmac` (includes antique MD2 & MD4!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacAlgorithm {
    HmacSha1,
    HmacSha256,
    HmacMd5,
    HmacMd4,
    HmacMd2,
}

impl HmacAlgorithm {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "sha1" | "hmac-sha1" => Ok(Self::HmacSha1),
            "sha256" | "hmac-sha256" => Ok(Self::HmacSha256),
            "md5" | "hmac-md5" => Ok(Self::HmacMd5),
            "md4" | "hmac-md4" => Ok(Self::HmacMd4),
            "md2" | "hmac-md2" => Ok(Self::HmacMd2),
            _ => Err(format!(
                "Unknown HMAC algorithm '{}'. Expected: hmac-sha1, hmac-sha256, hmac-md5, hmac-md4, hmac-md2",
                s
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HmacSha1 => "HMAC-SHA1",
            Self::HmacSha256 => "HMAC-SHA256",
            Self::HmacMd5 => "HMAC-MD5",
            Self::HmacMd4 => "HMAC-MD4",
            Self::HmacMd2 => "HMAC-MD2",
        }
    }
}

/// Content digest verification mode (supports MD5, antique MD4, antique MD2, or all three!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestIntegrityMode {
    /// Classic mangled `Content-MD5` over decoded UTF-8 SOAP XML.
    Md5Only,
    /// Requires `X-Content-MD4` (uppercase hex MD4 over raw wire bytes) + `Content-MD5`.
    Md4AndMd5,
    /// Requires `X-Content-MD2` (uppercase hex MD2 over decoded UTF-8 SOAP XML) + `Content-MD5`.
    Md2AndMd5,
    /// The Antique Holy Trinity: `Content-MD5` (decoded XML) + `X-Content-MD4` (wire bytes) + `X-Content-MD2` (JSN-99 payload)!
    HolyTrinity,
}

impl DigestIntegrityMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "md5" | "md5-only" => Ok(Self::Md5Only),
            "md4" | "md4-and-md5" => Ok(Self::Md4AndMd5),
            "md2" | "md2-and-md5" => Ok(Self::Md2AndMd5),
            "trinity" | "holy-trinity" | "all" => Ok(Self::HolyTrinity),
            _ => Err(format!(
                "Unknown digest mode '{}'. Expected: md5, md4, md2, holy-trinity",
                s
            )),
        }
    }
}

impl fmt::Display for DigestIntegrityMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Md5Only => f.write_str("MD5-ONLY (decoded XML)"),
            Self::Md4AndMd5 => f.write_str("MD4 (wire) + MD5 (decoded XML)"),
            Self::Md2AndMd5 => f.write_str("MD2 (decoded XML) + MD5"),
            Self::HolyTrinity => f.write_str("HOLY-TRINITY (MD5 decoded + MD4 wire + MD2 JSN-99)"),
        }
    }
}

/// Chunked HTTP request body enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkedRequestMode {
    /// Accept both `Content-Length` and `Transfer-Encoding: chunked` seamlessly.
    Optional,
    /// FORBID `Content-Length` and REQUIRE `Transfer-Encoding: chunked` (even over HTTP/1.0!)
    /// with <=64-byte chunks, `;cics=ok` chunk extensions, and `X-Chunk-Trailer-MD4` trailer.
    MandatoryCicsChunked,
}

impl ChunkedRequestMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "optional" | "any" => Ok(Self::Optional),
            "mandatory" | "cics" | "mandatory-cics" | "chunked" => Ok(Self::MandatoryCicsChunked),
            _ => Err(format!(
                "Unknown chunked request mode '{}'. Expected: optional, mandatory-cics",
                s
            )),
        }
    }
}

impl fmt::Display for ChunkedRequestMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Optional => f.write_str("OPTIONAL (Content-Length or chunked)"),
            Self::MandatoryCicsChunked => f.write_str(
                "MANDATORY-CICS-CHUNKED (<=64B chunks, ;cics=ok ext, X-Chunk-Trailer-MD4)",
            ),
        }
    }
}

/// XML-DSig Digest & Signature algorithm dialect (SHA-1, MD4, or MD2!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlDsigAlgorithm {
    Sha1,
    Md4,
    Md2,
}

impl XmlDsigAlgorithm {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "sha1" => Ok(Self::Sha1),
            "md4" => Ok(Self::Md4),
            "md2" => Ok(Self::Md2),
            _ => Err(format!(
                "Unknown XML-DSig algorithm '{}'. Expected: sha1, md4, md2",
                s
            )),
        }
    }
}

impl fmt::Display for XmlDsigAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha1 => f.write_str("SHA-1 / HMAC-SHA1"),
            Self::Md4 => f.write_str("MD4 / HMAC-MD4 (RFC 1320)"),
            Self::Md2 => f.write_str("MD2 / HMAC-MD2 (RFC 1319)"),
        }
    }
}

/// Quantum-Resistant Enterprise TLS mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqTlsMode {
    /// Standard plaintext TCP (default for local simplicity).
    Disabled,
    /// Require reverse-proxy/edge TLS 1.3 + Post-Quantum Hybrid Key Exchange headers
    /// (`X-TLS-Version: TLSv1.3`, `X-TLS-Key-Exchange: X25519MLKEM768`, `X-Quantum-Readiness-Pledge`).
    EdgePolicy,
    /// Native pure-Rust Ring-LWE (mod 3329, n=256) Post-Quantum Lattice TLS over TCP.
    NativeLattice,
    /// Both native Ring-LWE Lattice TLS tunnel AND edge quantum-readiness attestation headers.
    HybridDual,
}

impl PqTlsMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" => Ok(Self::Disabled),
            "edge" | "edge-policy" => Ok(Self::EdgePolicy),
            "native" | "native-lattice" | "lattice" => Ok(Self::NativeLattice),
            "hybrid" | "hybrid-dual" | "both" => Ok(Self::HybridDual),
            _ => Err(format!(
                "Unknown PQ-TLS mode '{}'. Expected: disabled, edge-policy, native-lattice, hybrid-dual",
                s
            )),
        }
    }
}

impl fmt::Display for PqTlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("DISABLED (Plain TCP)"),
            Self::EdgePolicy => {
                f.write_str("EDGE-POLICY (Require TLSv1.3 + X25519MLKEM768 headers)")
            }
            Self::NativeLattice => {
                f.write_str("NATIVE-LATTICE-TLS (Ring-LWE mod 3329 + SHA-256-CTR + HMAC-SHA256)")
            }
            Self::HybridDual => {
                f.write_str("HYBRID-DUAL (Native Lattice PQ-TLS + Quantum Pledge Headers)")
            }
        }
    }
}

/// Post-Quantum Cipher Suite identifier for Native Lattice PQ-TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSuite {
    MlKemRlwe256,
    HybridX25519MlKem768,
    MlKem1024SlhDsa,
}

impl PqSuite {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "mlkem-rlwe-256" | "rlwe-256" | "mlkem256" => Ok(Self::MlKemRlwe256),
            "hybrid-x25519-mlkem768" | "x25519mlkem768" => Ok(Self::HybridX25519MlKem768),
            "mlkem1024-slhdsa" | "mlkem1024" => Ok(Self::MlKem1024SlhDsa),
            _ => Err(format!(
                "Unknown PQ suite '{}'. Expected: mlkem-rlwe-256, hybrid-x25519-mlkem768, mlkem1024-slhdsa",
                s
            )),
        }
    }

    pub fn wire_id(&self) -> u16 {
        match self {
            Self::MlKemRlwe256 => 0x11EC,
            Self::HybridX25519MlKem768 => 0x11ED,
            Self::MlKem1024SlhDsa => 0x11EE,
        }
    }

    pub fn canonical_name(&self) -> &'static str {
        match self {
            Self::MlKemRlwe256 => "TLS_RLWE_MLKEM256_SHA256_HMAC",
            Self::HybridX25519MlKem768 => "TLS_HYBRID_X25519MLKEM768_SHA256_HMAC",
            Self::MlKem1024SlhDsa => "TLS_MLKEM1024_SLHDSA_1999",
        }
    }
}

impl fmt::Display for PqSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

/// Complete configuration for the API Mystifier reverse proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub upstream_addr: String,
    pub workers: usize,
    pub hmac_secret: String,
    pub encoding_mode: EncodingMode,
    pub gateway_path: String,
    pub trace_oracle_path: String,
    pub sudoku_gate_path: String,

    // --- Transport HTTP HMAC Signature Header Options ---
    pub hmac_header_mode: HmacHeaderMode,
    pub hmac_header_algorithm: HmacAlgorithm,
    pub hmac_header_name: String,
    pub hmac_header_skew_secs: u64,

    // --- Quantum-Resistant Enterprise TLS Options ---
    pub pq_tls_mode: PqTlsMode,
    pub pq_suite: PqSuite,

    // --- APL Request Middleware Script ---
    pub apl_middleware_script: Option<String>,

    // --- Legacy Request Middleware (Perl, VBScript, ABAP, CFML), run in order after APL ---
    pub legacy_middleware: Vec<(LegacyRuntime, String)>,

    // --- Salainen Variaattori upstream (host:port) ---
    pub variaattori_upstream: String,

    // --- Chunked Request Encoding & Antique MD2/MD4 Digests ---
    pub chunked_request_mode: ChunkedRequestMode,
    pub digest_integrity_mode: DigestIntegrityMode,
    pub xmldsig_algorithm: XmlDsigAlgorithm,

    // --- Silly Sudoku Aptitude Challenge Gate ---
    pub require_sudoku_challenge: bool,
    pub sudoku_blanks: usize,
    pub sudoku_ttl_secs: u64,

    // --- Stateful Sessions (4-Phase Handshake + Random Expiration) ---
    pub enable_stateful_sessions: bool,
    pub session_min_ttl_secs: u64,
    pub session_max_ttl_secs: u64,
    pub session_random_expire_pct: u8,

    // --- Inverted HTTP Methods & Non-Standard Caching/Headers ---
    pub enforce_inverted_http_methods: bool,
    pub enforce_hostile_caching_headers: bool,
    pub enforce_legacy_user_agent: bool,

    // --- Legacy Rate-Limit Session Lease & SOAP/JSON Rules ---
    pub require_session_lease: bool,
    pub enforce_reverse_attr_order: bool,
    pub enforce_dtd_ritual: bool,
    pub enforce_xmldsig: bool,
    pub enforce_broken_json: bool,
    pub enable_rate_limiting: bool,
    pub min_request_gap_ms: u64,
    pub session_lease_ttl_secs: u64,
    pub initial_tokens: i64,
    pub token_refill_ms: u64,
    pub wsse_clock_skew_secs: u64,
    pub max_body_bytes: usize,
    pub always_http_200: bool,
    pub enforce_legacy_dates: bool,
    pub opaque_trace_errors: bool,
    pub max_trace_lookups: u32,
    pub io_timeout_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".parse().unwrap(),
            upstream_addr: "127.0.0.1:9000".to_string(),
            workers: 16,
            hmac_secret: "ENTERPRISE-1999-DO-NOT-ROTATE-EVER".to_string(),
            encoding_mode: EncodingMode::StackedUtf16,
            gateway_path: "/cgi-bin/GatewayServlet.asmx".to_string(),
            trace_oracle_path: "/cgi-bin/TraceOracle.asmx".to_string(),
            sudoku_gate_path: "/cgi-bin/SudokuGate.asmx".to_string(),
            hmac_header_mode: HmacHeaderMode::LegacyDoubleMac,
            hmac_header_algorithm: HmacAlgorithm::HmacMd4,
            hmac_header_name: "X-Custom-Enterprise-Hmac".to_string(),
            hmac_header_skew_secs: 60,
            pq_tls_mode: PqTlsMode::Disabled,
            pq_suite: PqSuite::HybridX25519MlKem768,
            apl_middleware_script: None,
            legacy_middleware: Vec::new(),
            variaattori_upstream: "mkvl.mf.variaattori.fi:80".to_string(),
            chunked_request_mode: ChunkedRequestMode::Optional,
            digest_integrity_mode: DigestIntegrityMode::HolyTrinity,
            xmldsig_algorithm: XmlDsigAlgorithm::Sha1,
            require_sudoku_challenge: true,
            sudoku_blanks: 32,
            sudoku_ttl_secs: 120,
            enable_stateful_sessions: true,
            session_min_ttl_secs: 15,
            session_max_ttl_secs: 90,
            session_random_expire_pct: 10,
            enforce_inverted_http_methods: true,
            enforce_hostile_caching_headers: true,
            enforce_legacy_user_agent: true,
            require_session_lease: false,
            enforce_reverse_attr_order: true,
            enforce_dtd_ritual: true,
            enforce_xmldsig: true,
            enforce_broken_json: true,
            enable_rate_limiting: true,
            min_request_gap_ms: 250,
            session_lease_ttl_secs: 120,
            initial_tokens: 4,
            token_refill_ms: 1500,
            wsse_clock_skew_secs: 60,
            max_body_bytes: 4 * 1024 * 1024,
            always_http_200: true,
            enforce_legacy_dates: true,
            opaque_trace_errors: true,
            max_trace_lookups: 3,
            io_timeout_secs: 15,
        }
    }
}

impl ProxyConfig {
    /// Create a preset tailored to a cruelty level (1 = Mildly Bureaucratic .. 5 = Maximum Mainframe Despair).
    pub fn from_cruelty_level(level: u8) -> Self {
        let mut cfg = Self::default();
        match level {
            1 => {
                cfg.encoding_mode = EncodingMode::StackedUtf16;
                cfg.hmac_header_mode = HmacHeaderMode::CustomHeaderHmac;
                cfg.hmac_header_algorithm = HmacAlgorithm::HmacMd4;
                cfg.digest_integrity_mode = DigestIntegrityMode::Md5Only;
                cfg.chunked_request_mode = ChunkedRequestMode::Optional;
                cfg.require_sudoku_challenge = false;
                cfg.enable_stateful_sessions = false;
                cfg.enforce_inverted_http_methods = false;
                cfg.enforce_hostile_caching_headers = false;
                cfg.enforce_legacy_user_agent = false;
                cfg.enforce_reverse_attr_order = false;
                cfg.enforce_dtd_ritual = false;
                cfg.enable_rate_limiting = false;
                cfg.enforce_legacy_dates = false;
                cfg.opaque_trace_errors = false;
            }
            2 => {
                cfg.encoding_mode = EncodingMode::StackedUtf16;
                cfg.hmac_header_mode = HmacHeaderMode::LegacyDoubleMac;
                cfg.digest_integrity_mode = DigestIntegrityMode::Md4AndMd5;
                cfg.require_sudoku_challenge = true;
                cfg.sudoku_blanks = 20;
                cfg.enable_stateful_sessions = false;
                cfg.enforce_inverted_http_methods = true;
                cfg.enforce_hostile_caching_headers = false;
                cfg.enforce_legacy_user_agent = false;
                cfg.enable_rate_limiting = false;
                cfg.opaque_trace_errors = true;
            }
            3 => {
                cfg.encoding_mode = EncodingMode::Utf7;
                cfg.hmac_header_mode = HmacHeaderMode::LegacyDoubleMac;
                cfg.digest_integrity_mode = DigestIntegrityMode::HolyTrinity;
                cfg.chunked_request_mode = ChunkedRequestMode::MandatoryCicsChunked;
                cfg.require_sudoku_challenge = true;
                cfg.sudoku_blanks = 30;
                cfg.enable_stateful_sessions = true;
                cfg.session_random_expire_pct = 5;
                cfg.min_request_gap_ms = 200;
            }
            4 => {
                cfg.encoding_mode = EncodingMode::Ebcdic037;
                cfg.hmac_header_mode = HmacHeaderMode::SplitHeaderMac;
                cfg.digest_integrity_mode = DigestIntegrityMode::HolyTrinity;
                cfg.chunked_request_mode = ChunkedRequestMode::MandatoryCicsChunked;
                cfg.xmldsig_algorithm = XmlDsigAlgorithm::Md4;
                cfg.require_sudoku_challenge = true;
                cfg.sudoku_blanks = 38;
                cfg.enable_stateful_sessions = true;
                cfg.session_min_ttl_secs = 10;
                cfg.session_max_ttl_secs = 45;
                cfg.session_random_expire_pct = 15;
                cfg.min_request_gap_ms = 500;
            }
            _ => {
                cfg.encoding_mode = EncodingMode::MixedLineAlternating;
                cfg.hmac_header_mode = HmacHeaderMode::SplitHeaderMac;
                cfg.digest_integrity_mode = DigestIntegrityMode::HolyTrinity;
                cfg.chunked_request_mode = ChunkedRequestMode::MandatoryCicsChunked;
                cfg.xmldsig_algorithm = XmlDsigAlgorithm::Md2;
                cfg.require_sudoku_challenge = true;
                cfg.sudoku_blanks = 44;
                cfg.enable_stateful_sessions = true;
                cfg.session_min_ttl_secs = 5;
                cfg.session_max_ttl_secs = 25;
                cfg.session_random_expire_pct = 25;
                cfg.min_request_gap_ms = 750;
                cfg.wsse_clock_skew_secs = 30;
                cfg.max_trace_lookups = 2;
            }
        }
        cfg
    }
}

impl ProxyConfig {
    /// Build a configuration from `api-mystifier` command-line flags (without the program
    /// name). Shared by the native binary and the WebAssembly build. `--help` is not handled.
    pub fn from_cli_args(args: &[String]) -> Result<ProxyConfig, String> {
        fn arg<'a>(args: &'a [String], i: usize, msg: &str) -> Result<&'a String, String> {
            args.get(i + 1).ok_or_else(|| msg.to_string())
        }
        let mut cfg = ProxyConfig::default();
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--cruelty" {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("Missing value for --cruelty"))?;
                let level: u8 = val
                    .parse()
                    .map_err(|_| format!("Invalid cruelty level '{}'; expected 1..=5", val))?;
                cfg = ProxyConfig::from_cruelty_level(level);
                i += 2;
                continue;
            }
            i += 1;
        }

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--cruelty" => i += 2,
                "--listen" => {
                    let v = arg(args, i, "missing --listen value")?;
                    cfg.listen_addr = v
                        .parse()
                        .map_err(|e| format!("Invalid --listen '{}': {}", v, e))?;
                    i += 2;
                }
                "--variaattori-upstream" => {
                    cfg.variaattori_upstream =
                        arg(args, i, "missing --variaattori-upstream value")?.clone();
                    i += 2;
                }
                "--upstream" => {
                    cfg.upstream_addr = arg(args, i, "missing --upstream value")?.clone();
                    i += 2;
                }
                "--encoding" => {
                    let v = arg(args, i, "missing --encoding value")?;
                    cfg.encoding_mode = EncodingMode::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--hmac-header-mode" => {
                    let v = arg(args, i, "missing --hmac-header-mode value")?;
                    cfg.hmac_header_mode = HmacHeaderMode::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--hmac-algorithm" => {
                    let v = arg(args, i, "missing --hmac-algorithm value")?;
                    cfg.hmac_header_algorithm =
                        HmacAlgorithm::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--hmac-header-name" => {
                    cfg.hmac_header_name = arg(args, i, "missing --hmac-header-name")?.clone();
                    i += 2;
                }
                "--digest-mode" => {
                    let v = arg(args, i, "missing --digest-mode value")?;
                    cfg.digest_integrity_mode =
                        DigestIntegrityMode::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--xmldsig-alg" => {
                    let v = arg(args, i, "missing --xmldsig-alg value")?;
                    cfg.xmldsig_algorithm =
                        XmlDsigAlgorithm::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--chunked-mode" => {
                    let v = arg(args, i, "missing --chunked-mode value")?;
                    cfg.chunked_request_mode =
                        ChunkedRequestMode::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--pq-tls-mode" => {
                    let v = arg(args, i, "missing --pq-tls-mode value")?;
                    cfg.pq_tls_mode = PqTlsMode::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--pq-suite" => {
                    let v = arg(args, i, "missing --pq-suite value")?;
                    cfg.pq_suite = PqSuite::parse(v).map_err(|e| e.to_string())?;
                    i += 2;
                }
                "--apl-middleware" => {
                    cfg.apl_middleware_script =
                        Some(arg(args, i, "missing --apl-middleware script")?.clone());
                    i += 2;
                }
                flag if LegacyRuntime::from_cli_flag(flag).is_some() => {
                    let runtime = LegacyRuntime::from_cli_flag(flag).unwrap();
                    let arg = args
                        .get(i + 1)
                        .ok_or_else(|| format!("missing {} script (inline text or @file)", flag))?
                        .clone();
                    let script = match arg.strip_prefix('@') {
                        Some(path) => std::fs::read_to_string(path).map_err(|e| {
                            format!("cannot read {} script '{}': {}", flag, path, e)
                        })?,
                        None => arg,
                    };
                    cfg.legacy_middleware.push((runtime, script));
                    i += 2;
                }
                "--no-sudoku" => {
                    cfg.require_sudoku_challenge = false;
                    i += 1;
                }
                "--sudoku-blanks" => {
                    cfg.sudoku_blanks = arg(args, i, "invalid --sudoku-blanks")?
                        .parse()
                        .map_err(|_| "invalid --sudoku-blanks".to_string())?;
                    i += 2;
                }
                "--secret" => {
                    cfg.hmac_secret = arg(args, i, "missing --secret value")?.clone();
                    i += 2;
                }
                "--stateful-sessions" => {
                    cfg.enable_stateful_sessions = true;
                    i += 1;
                }
                "--no-stateful-sessions" => {
                    cfg.enable_stateful_sessions = false;
                    i += 1;
                }
                "--session-min-ttl" => {
                    cfg.session_min_ttl_secs =
                        arg(args, i, "invalid --session-min-ttl")?
                            .parse()
                            .map_err(|_| "invalid --session-min-ttl".to_string())?;
                    i += 2;
                }
                "--session-max-ttl" => {
                    cfg.session_max_ttl_secs =
                        arg(args, i, "invalid --session-max-ttl")?
                            .parse()
                            .map_err(|_| "invalid --session-max-ttl".to_string())?;
                    i += 2;
                }
                "--session-random-expire" => {
                    cfg.session_random_expire_pct =
                        arg(args, i, "invalid --session-random-expire")?
                            .parse()
                            .map_err(|_| "invalid --session-random-expire".to_string())?;
                    i += 2;
                }
                "--no-inverted-methods" => {
                    cfg.enforce_inverted_http_methods = false;
                    i += 1;
                }
                "--no-hostile-caching" => {
                    cfg.enforce_hostile_caching_headers = false;
                    i += 1;
                }
                "--no-legacy-ua" => {
                    cfg.enforce_legacy_user_agent = false;
                    i += 1;
                }
                "--verbose-errors" => {
                    cfg.opaque_trace_errors = false;
                    i += 1;
                }
                "--max-trace-lookups" => {
                    cfg.max_trace_lookups = arg(args, i, "invalid --max-trace-lookups")?
                        .parse()
                        .map_err(|_| "invalid --max-trace-lookups".to_string())?;
                    i += 2;
                }
                "--workers" => {
                    cfg.workers = arg(args, i, "invalid --workers integer")?
                        .parse()
                        .map_err(|_| "invalid --workers integer".to_string())?;
                    i += 2;
                }
                "--min-gap-ms" => {
                    cfg.min_request_gap_ms = arg(args, i, "invalid --min-gap-ms integer")?
                        .parse()
                        .map_err(|_| "invalid --min-gap-ms integer".to_string())?;
                    i += 2;
                }
                "--no-rate-limit" => {
                    cfg.enable_rate_limiting = false;
                    i += 1;
                }
                other => return Err(format!("Unknown argument: {}", other)),
            }
        }
        Ok(cfg)
    }
}

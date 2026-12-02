//! Hostile "Broken JSON" (`JSN-99`) Parser & Bidirectional Transcoder to RFC 8259 JSON.
//!
//! `JSN-99` intentionally breaks compatibility with every RFC 8259 JSON library on Earth:
//! - MUST begin with the mandatory C-style header comment: `/* SCHEMA-REV: 1999.4 */`
//! - Standard double-quoted object keys (`"key"`) are REJECTED; keys MUST be single-quoted (`'key'`)
//! - Key/value separator MUST be fat-arrow `=>` (`:` is REJECTED)
//! - Standard double-quoted string values (`"abc"`) are REJECTED; strings MUST be backtick-quoted (`` `abc` ``)
//! - Arrays MUST use angle-pipe delimiters `<| ... |>` (`[...]` is REJECTED)
//! - Every non-empty object and array MUST end with a trailing comma `,`
//! - Top-level value MUST be terminated by a semicolon `;`
//! - Booleans MUST be `TRUE_FLAG` / `FALSE_FLAG` (`true` / `false` are REJECTED)
//! - Null MUST be `NIL_PTR` (`null` is REJECTED)
//! - Non-negative integers MUST have an explicit leading `+` (`+42`; bare `42` is REJECTED!)
//! - Floating-point numbers MUST use European comma decimal notation wrapped in `dec(...)` (e.g., `dec(+3,14)` or `dec(-0,5)`)

use std::fmt;

/// Minimal internal JSON AST (zero external dependencies).
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenJsonError {
    pub code: &'static str,
    pub message: String,
    pub offset: usize,
}

impl BrokenJsonError {
    fn new(code: &'static str, message: impl Into<String>, offset: usize) -> Self {
        Self {
            code,
            message: message.into(),
            offset,
        }
    }
}

impl fmt::Display for BrokenJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (at byte {}): {}",
            self.code, self.offset, self.message
        )
    }
}

// ============================================================================
// JSN-99 (Broken JSON) Parser
// ============================================================================

struct CursedParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> CursedParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn starts_with(&self, lit: &[u8]) -> bool {
        self.src[self.pos..].starts_with(lit)
    }

    fn parse_root(&mut self) -> Result<JsonValue, BrokenJsonError> {
        self.skip_ws();

        // Mandatory C-style schema header comment (invalid in standard JSON!)
        let header = b"/* SCHEMA-REV: 1999.4 */";
        if !self.starts_with(header) {
            // Detect standard RFC 8259 JSON to return an extra-hostile error!
            if matches!(self.peek(), Some(b'{') | Some(b'[') | Some(b'"')) {
                return Err(BrokenJsonError::new(
                    "ERR_STANDARD_JSON_REJECTED",
                    "Standard RFC 8259 JSON is strictly forbidden! Payload MUST begin with '/* SCHEMA-REV: 1999.4 */' and conform to JSN-99 specification.",
                    self.pos,
                ));
            }
            return Err(BrokenJsonError::new(
                "ERR_MISSING_SCHEMA_COMMENT",
                "Payload MUST start with mandatory header comment '/* SCHEMA-REV: 1999.4 */'",
                self.pos,
            ));
        }
        self.pos += header.len();
        self.skip_ws();

        let val = self.parse_value()?;
        self.skip_ws();

        if self.peek() != Some(b';') {
            return Err(BrokenJsonError::new(
                "ERR_MISSING_TERMINATING_SEMICOLON",
                "JSN-99 root expression MUST terminate with a COBOL-style semicolon ';'",
                self.pos,
            ));
        }
        self.pos += 1;
        self.skip_ws();

        if self.pos != self.src.len() {
            return Err(BrokenJsonError::new(
                "ERR_TRAILING_GARBAGE",
                "Unexpected trailing characters after terminating semicolon",
                self.pos,
            ));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonValue, BrokenJsonError> {
        self.skip_ws();
        let b = self.peek().ok_or_else(|| {
            BrokenJsonError::new(
                "ERR_UNEXPECTED_EOF",
                "Unexpected end of JSN-99 input",
                self.pos,
            )
        })?;

        match b {
            b'{' => self.parse_object(),
            b'[' => Err(BrokenJsonError::new(
                "ERR_FORBIDDEN_STANDARD_ARRAY",
                "Standard JSON arrays '[...]' are rejected! Use JSN-99 angle-pipe lists '<| ... |>'",
                self.pos,
            )),
            b'<' if self.starts_with(b"<|") => self.parse_array(),
            b'"' => Err(BrokenJsonError::new(
                "ERR_FORBIDDEN_DOUBLE_QUOTED_STRING",
                "Standard double-quoted strings are forbidden! Wrap JSN-99 strings in backticks (`...`)",
                self.pos,
            )),
            b'`' => self.parse_backtick_string().map(JsonValue::String),
            b'+' | b'-' => self.parse_signed_int(),
            b'0'..=b'9' => Err(BrokenJsonError::new(
                "ERR_AMBIGUOUS_NUMBER_POLARITY",
                "Unsigned bare numbers are forbidden! Positive integers MUST include an explicit '+' prefix (e.g., '+42')",
                self.pos,
            )),
            _ => {
                if self.starts_with(b"TRUE_FLAG") {
                    self.pos += 9;
                    Ok(JsonValue::Bool(true))
                } else if self.starts_with(b"FALSE_FLAG") {
                    self.pos += 10;
                    Ok(JsonValue::Bool(false))
                } else if self.starts_with(b"NIL_PTR") {
                    self.pos += 7;
                    Ok(JsonValue::Null)
                } else if self.starts_with(b"dec(") {
                    self.parse_cursed_decimal()
                } else if self.starts_with(b"true") || self.starts_with(b"false") {
                    Err(BrokenJsonError::new(
                        "ERR_FORBIDDEN_STANDARD_BOOL",
                        "Standard JSON booleans 'true'/'false' are rejected! Use TRUE_FLAG or FALSE_FLAG",
                        self.pos,
                    ))
                } else if self.starts_with(b"null") {
                    Err(BrokenJsonError::new(
                        "ERR_FORBIDDEN_STANDARD_NULL",
                        "Standard JSON 'null' is rejected! Use NIL_PTR",
                        self.pos,
                    ))
                } else {
                    Err(BrokenJsonError::new(
                        "ERR_INVALID_JSN99_TOKEN",
                        format!("Unexpected token starting with '{}'", b as char),
                        self.pos,
                    ))
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, BrokenJsonError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }

        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            if self.peek() == Some(b'"') {
                return Err(BrokenJsonError::new(
                    "ERR_FORBIDDEN_DOUBLE_QUOTED_KEY",
                    "Double-quoted JSON object keys are rejected! JSN-99 requires single-quoted keys ('key')",
                    self.pos,
                ));
            }
            if self.peek() != Some(b'\'') {
                return Err(BrokenJsonError::new(
                    "ERR_EXPECTED_SINGLE_QUOTED_KEY",
                    "Expected single-quoted object key ('key')",
                    self.pos,
                ));
            }
            let key = self.parse_single_quoted_key()?;
            self.skip_ws();

            if self.peek() == Some(b':') {
                return Err(BrokenJsonError::new(
                    "ERR_FORBIDDEN_COLON_SEPARATOR",
                    "Standard JSON ':' separator is rejected! Use fat-arrow '=>' in JSN-99",
                    self.pos,
                ));
            }
            if !self.starts_with(b"=>") {
                return Err(BrokenJsonError::new(
                    "ERR_EXPECTED_FAT_ARROW",
                    "Expected '=>' between object key and value",
                    self.pos,
                ));
            }
            self.pos += 2;

            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();

            // Mandatory trailing comma! Even before '}'!
            if self.peek() != Some(b',') {
                return Err(BrokenJsonError::new(
                    "ERR_MISSING_MANDATORY_TRAILING_COMMA",
                    "JSN-99 requires a comma ',' after EVERY object property, including the final property before '}'",
                    self.pos,
                ));
            }
            self.pos += 1;
        }

        Ok(JsonValue::Object(entries))
    }

    fn parse_array(&mut self) -> Result<JsonValue, BrokenJsonError> {
        self.pos += 2; // '<|'
        self.skip_ws();
        let mut items = Vec::new();
        if self.starts_with(b"|>") {
            self.pos += 2;
            return Ok(JsonValue::Array(items));
        }

        loop {
            self.skip_ws();
            if self.starts_with(b"|>") {
                self.pos += 2;
                break;
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();

            if self.peek() != Some(b',') {
                return Err(BrokenJsonError::new(
                    "ERR_MISSING_ARRAY_TRAILING_COMMA",
                    "JSN-99 requires a comma ',' after EVERY list item, including the final item before '|>'",
                    self.pos,
                ));
            }
            self.pos += 1;
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_single_quoted_key(&mut self) -> Result<String, BrokenJsonError> {
        self.pos += 1; // opening '\''
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'\'' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self.read_escape()?;
                out.push(esc);
            } else {
                out.push(b as char);
            }
        }
        Err(BrokenJsonError::new(
            "ERR_UNTERMINATED_KEY",
            "Unterminated single-quoted key",
            self.pos,
        ))
    }

    fn parse_backtick_string(&mut self) -> Result<String, BrokenJsonError> {
        self.pos += 1; // opening '`'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'`' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.read_escape()?;
                out.push(esc);
            } else {
                // Handle UTF-8 multi-byte characters cleanly
                let rest = std::str::from_utf8(&self.src[self.pos..]).map_err(|_| {
                    BrokenJsonError::new("ERR_INVALID_UTF8", "Invalid UTF-8 in string", self.pos)
                })?;
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(BrokenJsonError::new(
            "ERR_UNTERMINATED_STRING",
            "Unterminated backtick string",
            self.pos,
        ))
    }

    fn read_escape(&mut self) -> Result<char, BrokenJsonError> {
        let esc = self.peek().ok_or_else(|| {
            BrokenJsonError::new(
                "ERR_UNTERMINATED_ESCAPE",
                "EOF inside escape sequence",
                self.pos,
            )
        })?;
        self.pos += 1;
        match esc {
            b'`' => Ok('`'),
            b'\'' => Ok('\''),
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                if self.pos + 4 > self.src.len() {
                    return Err(BrokenJsonError::new(
                        "ERR_BAD_UNICODE_ESCAPE",
                        "Incomplete \\uXXXX escape",
                        self.pos,
                    ));
                }
                let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4]).map_err(|_| {
                    BrokenJsonError::new("ERR_BAD_UNICODE_ESCAPE", "Non-ASCII hex", self.pos)
                })?;
                let cp = u32::from_str_radix(hex, 16).map_err(|_| {
                    BrokenJsonError::new("ERR_BAD_UNICODE_ESCAPE", "Invalid hex digits", self.pos)
                })?;
                self.pos += 4;
                char::from_u32(cp).ok_or_else(|| {
                    BrokenJsonError::new(
                        "ERR_BAD_UNICODE_ESCAPE",
                        "Invalid Unicode scalar",
                        self.pos,
                    )
                })
            }
            _ => Err(BrokenJsonError::new(
                "ERR_UNKNOWN_ESCAPE",
                format!("Unknown escape '\\{}'", esc as char),
                self.pos,
            )),
        }
    }

    fn parse_signed_int(&mut self) -> Result<JsonValue, BrokenJsonError> {
        let start = self.pos;
        self.pos += 1; // '+' or '-'
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(BrokenJsonError::new(
                "ERR_EXPECTED_DIGITS",
                "Expected digits after sign",
                self.pos,
            ));
        }
        if self.peek() == Some(b'.') {
            return Err(BrokenJsonError::new(
                "ERR_FORBIDDEN_DOT_FLOAT",
                "Dot-separated floats are rejected! Use European comma decimal notation: dec(+3,14)",
                self.pos,
            ));
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
        let val = s.parse::<i64>().map_err(|_| {
            BrokenJsonError::new(
                "ERR_INT_OVERFLOW",
                format!("Integer out of range: {}", s),
                start,
            )
        })?;
        Ok(JsonValue::Int(val))
    }

    fn parse_cursed_decimal(&mut self) -> Result<JsonValue, BrokenJsonError> {
        let start = self.pos;
        self.pos += 4; // "dec("
        let inner_start = self.pos;
        while let Some(b) = self.peek() {
            if b == b')' {
                break;
            }
            self.pos += 1;
        }
        if self.peek() != Some(b')') {
            return Err(BrokenJsonError::new(
                "ERR_UNTERMINATED_DEC",
                "Expected ')' closing dec(...) literal",
                start,
            ));
        }
        let inner = std::str::from_utf8(&self.src[inner_start..self.pos]).unwrap();
        self.pos += 1; // ')'
        if !(inner.starts_with('+') || inner.starts_with('-')) {
            return Err(BrokenJsonError::new(
                "ERR_DEC_MISSING_SIGN",
                "dec(...) value MUST carry explicit '+' or '-' sign (e.g., dec(+3,14))",
                start,
            ));
        }
        if !inner.contains(',') || inner.contains('.') {
            return Err(BrokenJsonError::new(
                "ERR_DEC_COMMA_REQUIRED",
                "dec(...) MUST use a comma ',' decimal separator and NEVER a period '.'",
                start,
            ));
        }
        let normalized = inner.replace(',', ".");
        let val = normalized.parse::<f64>().map_err(|_| {
            BrokenJsonError::new(
                "ERR_INVALID_DEC",
                format!("Invalid decimal: {}", inner),
                start,
            )
        })?;
        Ok(JsonValue::Float(val))
    }
}

/// Parse a cursed `JSN-99` payload into `JsonValue`, strictly rejecting standard JSON.
pub fn parse_cursed_json(input: &str) -> Result<JsonValue, BrokenJsonError> {
    CursedParser::new(input).parse_root()
}

/// Emit a `JsonValue` as cursed `JSN-99` format (for responses and the Penitent Client).
pub fn emit_cursed_json(value: &JsonValue) -> String {
    let mut out = String::from("/* SCHEMA-REV: 1999.4 */\n");
    write_cursed_value(value, &mut out, 0);
    out.push(';');
    out
}

fn write_cursed_value(value: &JsonValue, out: &mut String, indent: usize) {
    match value {
        JsonValue::Null => out.push_str("NIL_PTR"),
        JsonValue::Bool(true) => out.push_str("TRUE_FLAG"),
        JsonValue::Bool(false) => out.push_str("FALSE_FLAG"),
        JsonValue::Int(n) => {
            if *n >= 0 {
                out.push('+');
            }
            out.push_str(&n.to_string());
        }
        JsonValue::Float(f) => {
            out.push_str("dec(");
            if *f >= 0.0 {
                out.push('+');
            }
            let s = format!("{}", f);
            if s.contains('.') {
                out.push_str(&s.replace('.', ","));
            } else {
                out.push_str(&s);
                out.push_str(",0");
            }
            out.push(')');
        }
        JsonValue::String(s) => {
            out.push('`');
            for ch in s.chars() {
                match ch {
                    '`' => out.push_str("\\`"),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('`');
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("<||>");
                return;
            }
            out.push_str("<|\n");
            for item in items {
                push_indent(out, indent + 2);
                write_cursed_value(item, out, indent + 2);
                out.push_str(",\n");
            }
            push_indent(out, indent);
            out.push_str("|>");
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (k, v) in entries {
                push_indent(out, indent + 2);
                out.push('\'');
                for ch in k.chars() {
                    match ch {
                        '\'' => out.push_str("\\'"),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c => out.push(c),
                    }
                }
                out.push_str("' => ");
                write_cursed_value(v, out, indent + 2);
                out.push_str(",\n");
            }
            push_indent(out, indent);
            out.push('}');
        }
    }
}

fn push_indent(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

// ============================================================================
// Clean RFC 8259 Standard JSON Emitter & Parser (for talking to clean upstreams)
// ============================================================================

/// Emit clean, valid RFC 8259 JSON for forwarding to the upstream REST API.
pub fn emit_standard_json(value: &JsonValue) -> String {
    let mut out = String::new();
    write_standard_value(value, &mut out);
    out
}

fn write_standard_value(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => out.push_str(&n.to_string()),
        JsonValue::Float(f) => {
            if f.is_finite() {
                out.push_str(&format!("{}", f));
            } else {
                out.push_str("null");
            }
        }
        JsonValue::String(s) => write_std_escaped_str(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_standard_value(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_std_escaped_str(k, out);
                out.push(':');
                write_standard_value(v, out);
            }
            out.push('}');
        }
    }
}

fn write_std_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct StdJsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> StdJsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(format!("Trailing characters at byte {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "Unexpected EOF in JSON".to_string())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsonValue::Bool(true))
            }
            b'f' if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsonValue::Bool(false))
            }
            b'n' if self.src[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonValue::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("Unexpected byte 0x{:02X} at {}", b, self.pos)),
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("Expected '\"' for object key at {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("Expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("Expected ',' or '}}' at {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(entries))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("Expected ',' or ']' at {}", self.pos)),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| "EOF in escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.src.len() {
                            return Err("Truncated \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
                            .map_err(|_| "Bad UTF-8 in \\u".to_string())?;
                        let mut cp = u32::from_str_radix(hex, 16)
                            .map_err(|_| "Invalid hex in \\u".to_string())?;
                        self.pos += 4;
                        // RFC 8259 section 7: a character outside the BMP is a UTF-16
                        // surrogate pair of two \u escapes (JSON.stringify emits these).
                        if (0xD800..0xDC00).contains(&cp)
                            && self.src[self.pos..].starts_with(b"\\u")
                            && self.pos + 6 <= self.src.len()
                        {
                            let low = std::str::from_utf8(&self.src[self.pos + 2..self.pos + 6])
                                .ok()
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .filter(|lo| (0xDC00..0xE000).contains(lo));
                            if let Some(lo) = low {
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                self.pos += 6;
                            }
                        }
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                    _ => return Err(format!("Invalid escape \\{}", esc as char)),
                }
            } else {
                let rest = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
        if is_float {
            s.parse::<f64>()
                .map(JsonValue::Float)
                .map_err(|_| format!("Invalid float: {}", s))
        } else {
            // Integers beyond i64 are still valid JSON numbers: keep them as doubles.
            s.parse::<i64>()
                .map(JsonValue::Int)
                .or_else(|_| s.parse::<f64>().map(JsonValue::Float))
                .map_err(|_| format!("Invalid int: {}", s))
        }
    }
}

/// Parse standard RFC 8259 JSON returned by the clean upstream API.
pub fn parse_standard_json(input: &str) -> Result<JsonValue, String> {
    StdJsonParser::new(input).parse_root()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_standard_valid_json() {
        let valid_json = r#"{"name": "Alice", "age": 30, "active": true, "tags": ["rust"]}"#;
        let err = parse_cursed_json(valid_json).unwrap_err();
        assert_eq!(err.code, "ERR_STANDARD_JSON_REJECTED");

        // Even with header comment, double-quoted keys are rejected
        let still_std = "/* SCHEMA-REV: 1999.4 */ {\"name\": \"Alice\"};";
        let err = parse_cursed_json(still_std).unwrap_err();
        assert_eq!(err.code, "ERR_FORBIDDEN_DOUBLE_QUOTED_KEY");

        // Unsigned numbers rejected
        let unsigned = "/* SCHEMA-REV: 1999.4 */ {'age' => 30,};";
        let err = parse_cursed_json(unsigned).unwrap_err();
        assert_eq!(err.code, "ERR_AMBIGUOUS_NUMBER_POLARITY");

        // Missing trailing comma rejected
        let no_trailing = "/* SCHEMA-REV: 1999.4 */ {'age' => +30};";
        let err = parse_cursed_json(no_trailing).unwrap_err();
        assert_eq!(err.code, "ERR_MISSING_MANDATORY_TRAILING_COMMA");
    }

    #[test]
    fn full_bidirectional_roundtrip() {
        let std_in = r#"{"name":"Alice","score":42,"temp":-7,"pi":3.14,"active":true,"deleted":false,"meta":null,"tags":["rust","soap"]}"#;
        let ast = parse_standard_json(std_in).unwrap();
        let cursed = emit_cursed_json(&ast);
        assert!(cursed.contains("/* SCHEMA-REV: 1999.4 */"));
        assert!(cursed.contains("'name' => `Alice`,"));
        assert!(cursed.contains("+42"));
        assert!(cursed.contains("dec(+3,14)"));
        assert!(cursed.contains("TRUE_FLAG"));
        assert!(cursed.contains("FALSE_FLAG"));
        assert!(cursed.contains("NIL_PTR"));
        assert!(cursed.contains("<|"));

        let parsed_back = parse_cursed_json(&cursed).unwrap();
        assert_eq!(parsed_back, ast);
        assert_eq!(emit_standard_json(&parsed_back), std_in);
    }

    #[test]
    fn standard_json_decodes_utf16_surrogate_pair_escapes() {
        // JSON.stringify-style escapes for U+1F6F0 SATELLITE + U+FE0F, as emitted by the
        // ASCII-only abap-vb and mumps carriers.
        let parsed = parse_standard_json(r#"{"e":"🛰️","x":"ä"}"#).unwrap();
        assert_eq!(
            parsed,
            JsonValue::Object(vec![
                (
                    "e".to_string(),
                    JsonValue::String("\u{1F6F0}\u{FE0F}".to_string())
                ),
                ("x".to_string(), JsonValue::String("\u{e4}".to_string())),
            ])
        );
        // A lone high surrogate is still dropped rather than producing invalid UTF-8.
        assert_eq!(
            parse_standard_json(r#""a\ud83db""#).unwrap(),
            JsonValue::String("ab".to_string())
        );
    }
}

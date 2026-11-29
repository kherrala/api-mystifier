//! **Esoteric Date Formats** (Enterprise Temporal Obfuscation Layer).
//!
//! *"Why use ISO 8601 when you can use a 1970s mainframe ordinal date with the
//! century surgically removed?"*
//!
//! Rust port of `netlify/lib/esoteric_dates.mjs`. Outputs and error messages are
//! byte-for-byte identical to the JavaScript reference (verified against the golden
//! table in `tests/fixtures/esoteric_dates_golden.tsv`).
//!
//! All calendar math is done on integer Julian Day Numbers (JDN) with floor division.
//!
//! ISO profile accepted / produced:
//! * date: `YYYY-MM-DD` (proleptic Gregorian, years 0001–9999)
//! * datetime: `YYYY-MM-DDTHH:MM:SS[.fffffff]Z` on output; on input any
//!   `YYYY-MM-DDTHH:MM:SS[.f{1,9}](Z|±HH:MM)` is accepted and normalised to UTC.
//!   Leap seconds (`SS=60`) are rejected.
//!
//! Date-only formats silently drop the time of day of a datetime input (after
//! converting it to UTC). Datetime formats (`unix32`, `vms`) accept a plain date as
//! midnight UTC and always return a datetime.
//!
//! `y2k_broken` formats store a two-digit year: the century is lost and always
//! decoded as 19xx; those formats are also `lossy`.

use crate::broken_json::JsonValue;
use std::fmt;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Metadata of one supported format (mirrors JS `FORMATS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateFormatInfo {
    pub id: &'static str,
    pub name: &'static str,
    /// Encoding of 1999-12-31 (or 1999-12-31T23:59:59Z, or 1799-11-09 = 18 Brumaire an VIII).
    pub example: &'static str,
    pub description: &'static str,
    pub lossy: bool,
    /// JS `y2k: "broken"`.
    pub y2k_broken: bool,
    /// JS `kind: "datetime"` (otherwise `"date"`).
    pub datetime: bool,
}

/// Error with a stable machine-readable code (`E-DATE-INVALID`, `E-Y2038`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsotericDateError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for EsotericDateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for EsotericDateError {}

type Res<T> = Result<T, EsotericDateError>;

fn fail<T>(code: &'static str, message: String) -> Res<T> {
    Err(EsotericDateError { code, message })
}

/// Result of [`transcode_json`] / [`untranscode_json`].
#[derive(Debug, Clone, PartialEq)]
pub struct Transcoded {
    pub value: JsonValue,
    pub converted: usize,
    /// `(path, value, error message)` of every candidate string that could not be converted.
    pub skipped: Vec<(String, String, String)>,
}

/// One leg (before / after midnight) of a [`RolloverReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverLeg {
    pub iso: String,
    pub encoded: Option<String>,
    pub decoded: Option<String>,
    pub error: Option<String>,
}

/// Result of [`y2k_rollover`] (mirrors the JS object).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverReport {
    pub format: String,
    /// `"ok"` or `"broken"`.
    pub y2k: &'static str,
    pub before: RolloverLeg,
    pub after: RolloverLeg,
    pub elapsed_days: Option<i64>,
    pub survived: bool,
    pub verdict: String,
}

// ---------------------------------------------------------------------------
// Integer helpers
// ---------------------------------------------------------------------------

/// Floor division (all divisors used here are positive).
const fn fdiv(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

/// Non-negative modulo.
const fn modp(a: i64, b: i64) -> i64 {
    a.rem_euclid(b)
}

/// JS `String(n).padStart(w, "0")`.
fn pad(n: i64, w: usize) -> String {
    format!("{:0>w$}", n.to_string(), w = w)
}

// ---------------------------------------------------------------------------
// Calendar core: Gregorian / Julian <-> JDN (Fliegel & Van Flandern style)
// ---------------------------------------------------------------------------

pub const fn is_gregorian_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub const fn is_julian_leap(y: i64) -> bool {
    modp(y, 4) == 0
}

const MONTH_DAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Days in month `m` (1..=12) of year `y`; `0` for an invalid month.
fn days_in_month(y: i64, m: i64, leap: fn(i64) -> bool) -> i64 {
    if !(1..=12).contains(&m) {
        return 0;
    }
    if m == 2 && leap(y) {
        29
    } else {
        MONTH_DAYS[(m - 1) as usize]
    }
}

pub const fn gregorian_to_jdn(y: i64, m: i64, d: i64) -> i64 {
    let a = fdiv(14 - m, 12);
    let yy = y + 4800 - a;
    let mm = m + 12 * a - 3;
    d + fdiv(153 * mm + 2, 5) + 365 * yy + fdiv(yy, 4) - fdiv(yy, 100) + fdiv(yy, 400) - 32045
}

pub const fn jdn_to_gregorian(jdn: i64) -> (i64, i64, i64) {
    let a = jdn + 32044;
    let b = fdiv(4 * a + 3, 146097);
    let c = a - fdiv(146097 * b, 4);
    let d = fdiv(4 * c + 3, 1461);
    let e = c - fdiv(1461 * d, 4);
    let m = fdiv(5 * e + 2, 153);
    (
        100 * b + d - 4800 + fdiv(m, 10),
        m + 3 - 12 * fdiv(m, 10),
        e - fdiv(153 * m + 2, 5) + 1,
    )
}

pub const fn julian_to_jdn(y: i64, m: i64, d: i64) -> i64 {
    let a = fdiv(14 - m, 12);
    let yy = y + 4800 - a;
    let mm = m + 12 * a - 3;
    d + fdiv(153 * mm + 2, 5) + 365 * yy + fdiv(yy, 4) - 32083
}

pub const fn jdn_to_julian(jdn: i64) -> (i64, i64, i64) {
    let c = jdn + 32082;
    let d = fdiv(4 * c + 3, 1461);
    let e = c - fdiv(1461 * d, 4);
    let m = fdiv(5 * e + 2, 153);
    (
        d - 4800 + fdiv(m, 10),
        m + 3 - 12 * fdiv(m, 10),
        e - fdiv(153 * m + 2, 5) + 1,
    )
}

const fn j(y: i64, m: i64, d: i64) -> i64 {
    gregorian_to_jdn(y, m, d)
}

const JDN_ISO_MIN: i64 = j(1, 1, 1); // 1721426
const JDN_ISO_MAX: i64 = j(9999, 12, 31); // 5373484
const JDN_UNIX_EPOCH: i64 = j(1970, 1, 1); // 2440588
const JDN_MJD_EPOCH: i64 = j(1858, 11, 17); // 2400001
const JDN_LILIAN_DAY0: i64 = j(1582, 10, 14); // Lilian day 1 = 1582-10-15

// ---------------------------------------------------------------------------
// ISO 8601 parsing / formatting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Parts {
    jdn: i64,
    /// Seconds since UTC midnight, 0..86400.
    sec: i64,
    /// 100 ns units, 0..10^7.
    ticks: i64,
}

fn is_digits(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(u8::is_ascii_digit)
}

/// Parse an all-ASCII-digit byte slice (callers guarantee `is_digits` and a sane length).
fn num(b: &[u8]) -> i64 {
    b.iter().fold(0i64, |n, &c| {
        n.saturating_mul(10).saturating_add(i64::from(c - b'0'))
    })
}

/// `^\d{4}-\d{2}-\d{2}` at the start of `b`.
fn iso_date_prefix(b: &[u8]) -> Option<(i64, i64, i64)> {
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !is_digits(&b[0..4]) || !is_digits(&b[5..7]) || !is_digits(&b[8..10]) {
        return None;
    }
    Some((num(&b[0..4]), num(&b[5..7]), num(&b[8..10])))
}

struct IsoDateTime {
    y: i64,
    mo: i64,
    d: i64,
    hh: i64,
    mi: i64,
    ss: i64,
    frac: Option<String>,
    /// `None` = `Z`, otherwise `(sign, hh, mm)`.
    offset: Option<(i64, i64, i64)>,
}

/// `^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$`
fn match_iso_datetime(s: &str) -> Option<IsoDateTime> {
    let b = s.as_bytes();
    let (y, mo, d) = iso_date_prefix(b)?;
    if b.len() < 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !is_digits(&b[11..13]) || !is_digits(&b[14..16]) || !is_digits(&b[17..19]) {
        return None;
    }
    let mut i = 19;
    let mut frac = None;
    if b[i] == b'.' {
        let start = i + 1;
        let mut k = start;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        if k == start || k - start > 9 {
            return None;
        }
        frac = Some(s[start..k].to_string());
        i = k;
    }
    let rest = &b[i..];
    let offset = if rest == b"Z" {
        None
    } else if rest.len() == 6
        && (rest[0] == b'+' || rest[0] == b'-')
        && is_digits(&rest[1..3])
        && rest[3] == b':'
        && is_digits(&rest[4..6])
    {
        let sign = if rest[0] == b'-' { -1 } else { 1 };
        Some((sign, num(&rest[1..3]), num(&rest[4..6])))
    } else {
        return None;
    };
    Some(IsoDateTime {
        y,
        mo,
        d,
        hh: num(&b[11..13]),
        mi: num(&b[14..16]),
        ss: num(&b[17..19]),
        frac,
        offset,
    })
}

fn match_iso_date(s: &str) -> Option<(i64, i64, i64)> {
    if s.len() != 10 {
        return None;
    }
    iso_date_prefix(s.as_bytes())
}

/// True if `s` has the lexical shape of an ISO date or datetime (it may still be invalid).
pub fn looks_like_iso(s: &str) -> bool {
    match_iso_date(s).is_some() || match_iso_datetime(s).is_some()
}

fn check_gregorian(y: i64, m: i64, d: i64, src: &str) -> Res<()> {
    if y < 1 {
        return fail(
            "E-DATE-RANGE",
            format!("'{src}': year 0000 is not supported (ISO profile is 0001-01-01..9999-12-31)."),
        );
    }
    if !(1..=12).contains(&m) {
        return fail(
            "E-DATE-INVALID",
            format!("'{src}': month {} does not exist.", pad(m, 2)),
        );
    }
    let dim = days_in_month(y, m, is_gregorian_leap);
    if d < 1 || d > dim {
        let why = if m == 2 && d == 29 {
            format!(" ({} is not a Gregorian leap year)", pad(y, 4))
        } else {
            String::new()
        };
        return fail(
            "E-DATE-INVALID",
            format!(
                "'{src}': {}-{}-{} does not exist{why}.",
                pad(y, 4),
                pad(m, 2),
                pad(d, 2)
            ),
        );
    }
    Ok(())
}

fn parse_iso(s: &str) -> Res<Parts> {
    if let Some((y, mo, d)) = match_iso_date(s) {
        check_gregorian(y, mo, d, s)?;
        return Ok(Parts {
            jdn: j(y, mo, d),
            sec: 0,
            ticks: 0,
        });
    }
    let Some(m) = match_iso_datetime(s) else {
        return fail(
            "E-DATE-INVALID",
            format!("'{s}' is not ISO 8601 (expected YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)."),
        );
    };
    check_gregorian(m.y, m.mo, m.d, s)?;
    if m.hh > 23 || m.mi > 59 {
        return fail(
            "E-DATE-INVALID",
            format!("'{s}': time of day out of range."),
        );
    }
    if m.ss > 59 {
        return fail(
            "E-DATE-INVALID",
            format!("'{s}': leap seconds are not supported by Enterprise Time (TM)."),
        );
    }
    // Fraction: keep 7 digits (100 ns), truncate beyond.
    let ticks = match &m.frac {
        Some(f) => {
            let mut f7: String = f.chars().take(7).collect();
            while f7.len() < 7 {
                f7.push('0');
            }
            num(f7.as_bytes())
        }
        None => 0,
    };
    let mut offset = 0;
    if let Some((sign, oh, om)) = m.offset {
        if oh > 23 || om > 59 {
            return fail("E-DATE-INVALID", format!("'{s}': UTC offset out of range."));
        }
        offset = sign * (oh * 3600 + om * 60);
    }
    let total = m.hh * 3600 + m.mi * 60 + m.ss - offset;
    let jdn = j(m.y, m.mo, m.d) + fdiv(total, 86400);
    if !(JDN_ISO_MIN..=JDN_ISO_MAX).contains(&jdn) {
        return fail(
            "E-DATE-RANGE",
            format!("'{s}' falls outside 0001-01-01..9999-12-31 once normalised to UTC."),
        );
    }
    Ok(Parts {
        jdn,
        sec: modp(total, 86400),
        ticks,
    })
}

/// JDN -> `YYYY-MM-DD` (Gregorian). Fails outside 0001..9999.
pub fn jdn_to_iso(jdn: i64) -> Result<String, EsotericDateError> {
    if !(JDN_ISO_MIN..=JDN_ISO_MAX).contains(&jdn) {
        return fail(
            "E-DATE-RANGE",
            format!("JDN {jdn} is outside the supported ISO range 0001-01-01..9999-12-31."),
        );
    }
    let (y, m, d) = jdn_to_gregorian(jdn);
    Ok(format!("{}-{}-{}", pad(y, 4), pad(m, 2), pad(d, 2)))
}

fn date_time_to_iso(p: Parts) -> Res<String> {
    let hh = fdiv(p.sec, 3600);
    let mi = fdiv(p.sec % 3600, 60);
    let ss = p.sec % 60;
    let frac = if p.ticks != 0 {
        format!(".{}", pad(p.ticks, 7))
    } else {
        String::new()
    };
    Ok(format!(
        "{}T{}:{}:{}{frac}Z",
        jdn_to_iso(p.jdn)?,
        pad(hh, 2),
        pad(mi, 2),
        pad(ss, 2)
    ))
}

// ---------------------------------------------------------------------------
// Conway's Doomsday algorithm (Gregorian)
// ---------------------------------------------------------------------------

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// Weekday name of an ISO date (or datetime, UTC) via Conway's Doomsday rule.
pub fn weekday_for(iso: &str) -> Result<&'static str, EsotericDateError> {
    let Parts { jdn, .. } = parse_iso(iso)?;
    let (y, m, d) = jdn_to_gregorian(jdn);
    let century = fdiv(y, 100);
    let yy = y % 100;
    let anchor = modp(5 * modp(century, 4) + 2, 7); // 1900 -> Wednesday, 2000 -> Tuesday
    let doomsday = modp(anchor + fdiv(yy, 12) + (yy % 12) + fdiv(yy % 12, 4), 7);
    let leap = is_gregorian_leap(y);
    // 1/3 (1/4 leap), 2/28 (2/29 leap), 3/14, 4/4, 5/9, 6/6, 7/11, 8/8, 9/5, 10/10, 11/7, 12/12
    let refs = [
        if leap { 4 } else { 3 },
        if leap { 29 } else { 28 },
        14,
        4,
        9,
        6,
        11,
        8,
        5,
        10,
        7,
        12,
    ];
    let r = refs[(m - 1) as usize];
    Ok(WEEKDAYS[modp(doomsday + d - r, 7) as usize])
}

// ---------------------------------------------------------------------------
// Roman numerals (canonical subtractive form, 1..3999)
// ---------------------------------------------------------------------------

const ROMAN: [(i64, &str); 13] = [
    (1000, "M"),
    (900, "CM"),
    (500, "D"),
    (400, "CD"),
    (100, "C"),
    (90, "XC"),
    (50, "L"),
    (40, "XL"),
    (10, "X"),
    (9, "IX"),
    (5, "V"),
    (4, "IV"),
    (1, "I"),
];

pub fn to_roman(n: i64) -> Result<String, EsotericDateError> {
    if !(1..=3999).contains(&n) {
        return fail(
            "E-ROMAN-RANGE",
            format!("{n} has no Roman numeral: MMMCMXCIX (3999) is the limit; 4000 needs a vinculum, which is not in EBCDIC."),
        );
    }
    let mut n = n;
    let mut out = String::new();
    for (v, s) in ROMAN {
        while n >= v {
            out.push_str(s);
            n -= v;
        }
    }
    Ok(out)
}

fn is_roman_upper(c: u8) -> bool {
    matches!(c, b'M' | b'D' | b'C' | b'L' | b'X' | b'V' | b'I')
}

pub fn from_roman(s: &str) -> Result<i64, EsotericDateError> {
    if s.is_empty() || !s.bytes().all(is_roman_upper) {
        return fail("E-ROMAN-INVALID", format!("'{s}' is not a Roman numeral."));
    }
    let mut n: i64 = 0;
    let mut i = 0;
    for (v, sym) in ROMAN {
        while s[i..].starts_with(sym) {
            n = n.saturating_add(v);
            i += sym.len();
        }
    }
    let canonical =
        i == s.len() && (1..=3999).contains(&n) && to_roman(n).ok().as_deref() == Some(s);
    if !canonical {
        return fail(
            "E-ROMAN-INVALID",
            format!("'{s}' is not a canonical Roman numeral (the Senate rejects creative numerals like IIII or IC)."),
        );
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// JS string semantics: whitespace, trim, NFC
// ---------------------------------------------------------------------------

/// JS `\s` / `String.prototype.trim` whitespace set.
fn is_js_ws(c: char) -> bool {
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

/// Characters JS regex `.` does not match (line terminators).
fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_ws)
}

/// Unicode NFC (canonical composition) without external crates.
///
/// Applies the singleton / excluded decompositions, Hangul composition and the
/// primary-composite pair table generated from ICU. Adjacent pairs are composed
/// greedily; canonical reordering of non-adjacent combining marks is not performed.
/// This never changes whether a Republican date matches, but an E-FORMAT message that
/// echoes an unknown month / sansculottide containing misordered marks (e.g.
/// `o\u{302}\u{323}`) may differ from Node's fully normalised text.
fn nfc(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out: Vec<char> = Vec::with_capacity(s.len());
    fn push(c: char, out: &mut Vec<char>) {
        if let Some(last) = out.last_mut() {
            if let Some(x) = compose_pair(*last, c) {
                *last = x;
                return;
            }
        }
        out.push(c);
    }
    for ch in s.chars() {
        match nfc_tables::SINGLES.binary_search_by_key(&(ch as u32), |e| e.0) {
            Ok(i) => {
                for &cp in nfc_tables::SINGLES[i].1 {
                    if let Some(c) = char::from_u32(cp) {
                        push(c, &mut out);
                    }
                }
            }
            Err(_) => push(ch, &mut out),
        }
    }
    out.into_iter().collect()
}

fn compose_pair(a: char, b: char) -> Option<char> {
    const S_BASE: u32 = 0xAC00;
    const L_BASE: u32 = 0x1100;
    const V_BASE: u32 = 0x1161;
    const T_BASE: u32 = 0x11A7;
    const L_COUNT: u32 = 19;
    const V_COUNT: u32 = 21;
    const T_COUNT: u32 = 28;
    const N_COUNT: u32 = V_COUNT * T_COUNT;
    const S_COUNT: u32 = L_COUNT * N_COUNT;
    let (a, b) = (a as u32, b as u32);
    if (L_BASE..L_BASE + L_COUNT).contains(&a) && (V_BASE..V_BASE + V_COUNT).contains(&b) {
        return char::from_u32(S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&a)
        && (a - S_BASE).is_multiple_of(T_COUNT)
        && (T_BASE + 1..T_BASE + T_COUNT).contains(&b)
    {
        return char::from_u32(a + (b - T_BASE));
    }
    nfc_tables::PAIRS
        .binary_search_by(|e| (e.0, e.1).cmp(&(a, b)))
        .ok()
        .and_then(|i| char::from_u32(nfc_tables::PAIRS[i].2))
}

// ---------------------------------------------------------------------------
// French Republican calendar
// ---------------------------------------------------------------------------
//
// Leap ("sextile") rule: the years actually observed by the Republic (an III, VII,
// XI), i.e. "an N is sextile iff N mod 4 == 3" within the supported range. Romme's
// unenacted rule would put 18 Brumaire an VIII one day off the coup of 1799-11-09.
// Supported range: 1 Vendémiaire an I (1792-09-22) .. 10 Nivôse an XIV (1805-12-31).

const FR_EPOCH: i64 = j(1792, 9, 22);
const FR_LAST: i64 = j(1805, 12, 31);
const FR_MONTHS: [&str; 12] = [
    "Vendémiaire",
    "Brumaire",
    "Frimaire",
    "Nivôse",
    "Pluviôse",
    "Ventôse",
    "Germinal",
    "Floréal",
    "Prairial",
    "Messidor",
    "Thermidor",
    "Fructidor",
];
const FR_SANSCULOTTIDES: [&str; 6] = [
    "jour de la Vertu",
    "jour du Génie",
    "jour du Travail",
    "jour de l'Opinion",
    "jour des Récompenses",
    "jour de la Révolution",
];

const fn fr_sextile(n: i64) -> bool {
    n % 4 == 3
}

const fn fr_year_start(n: i64) -> i64 {
    FR_EPOCH + 365 * (n - 1) + fdiv(n, 4)
}

fn fr_fold(s: &str) -> String {
    nfc(s).to_lowercase().replace(['\u{2019}', '`'], "'")
}

fn fr_range_check(jdn: i64, src: &str) -> Res<()> {
    if jdn < FR_EPOCH {
        return fail(
            "E-FRENCH-RANGE",
            format!("{src} predates 1 Vendémiaire an I (1792-09-22): the ancien régime is not a supported calendar."),
        );
    }
    if jdn > FR_LAST {
        return fail(
            "E-FRENCH-RANGE",
            format!("{src} is after 10 Nivôse an XIV (1805-12-31): the Republican calendar was abolished on 1806-01-01."),
        );
    }
    Ok(())
}

fn fr_encode(jdn: i64) -> Res<String> {
    fr_range_check(jdn, &jdn_to_iso(jdn)?)?;
    let mut n = fdiv(jdn - FR_EPOCH, 365);
    while fr_year_start(n + 1) <= jdn {
        n += 1;
    }
    while fr_year_start(n) > jdn {
        n -= 1;
    }
    let doy = jdn - fr_year_start(n); // 0-based
    let month = fdiv(doy, 30);
    if month == 12 {
        return Ok(format!(
            "{} an {}",
            FR_SANSCULOTTIDES[(doy - 360) as usize],
            to_roman(n)?
        ));
    }
    Ok(format!(
        "{} {} an {}",
        (doy % 30) + 1,
        FR_MONTHS[month as usize],
        to_roman(n)?
    ))
}

/// Captures of `^(?:(1er|\d{1,2}) (\S+)|(jour .+?)) an ([MDCLXVI]+)$` (flags `iu`).
struct FrCaps<'a> {
    day: Option<&'a str>,
    month: Option<&'a str>,
    jour: Option<&'a str>,
    year: &'a str,
}

/// ` an ([MDCLXVI]+)$` (case-insensitive) -> the numeral.
fn fr_tail(rest: &str) -> Option<&str> {
    let b = rest.as_bytes();
    if b.len() < 5
        || b[0] != b' '
        || !b[1].eq_ignore_ascii_case(&b'a')
        || !b[2].eq_ignore_ascii_case(&b'n')
        || b[3] != b' '
    {
        return None;
    }
    if b[4..]
        .iter()
        .all(|c| is_roman_upper(c.to_ascii_uppercase()))
    {
        Some(&rest[4..])
    } else {
        None
    }
}

fn fr_match(t: &str) -> Option<FrCaps<'_>> {
    let b = t.as_bytes();
    // Branch 1: (1er|\d{1,2}) (\S+) an R
    let mut day_lens: Vec<usize> = Vec::new();
    if b.len() >= 3
        && b[0] == b'1'
        && b[1].eq_ignore_ascii_case(&b'e')
        && b[2].eq_ignore_ascii_case(&b'r')
    {
        day_lens.push(3);
    }
    if b.len() >= 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit() {
        day_lens.push(2);
    }
    if !b.is_empty() && b[0].is_ascii_digit() {
        day_lens.push(1);
    }
    for dl in day_lens {
        let rest = &t[dl..];
        let Some(after_space) = rest.strip_prefix(' ') else {
            continue;
        };
        let run = after_space
            .char_indices()
            .find(|&(_, c)| is_js_ws(c))
            .map_or(after_space.len(), |(i, _)| i);
        if run == 0 {
            continue;
        }
        if let Some(year) = fr_tail(&after_space[run..]) {
            return Some(FrCaps {
                day: Some(&t[..dl]),
                month: Some(&after_space[..run]),
                jour: None,
                year,
            });
        }
    }
    // Branch 2: (jour .+?) an R
    if b.len() >= 5 && b[..4].eq_ignore_ascii_case(b"jour") && b[4] == b' ' {
        let body = &t[5..];
        for (i, ch) in body.char_indices() {
            if is_js_line_terminator(ch) {
                return None;
            }
            let end = i + ch.len_utf8();
            if let Some(year) = fr_tail(&body[end..]) {
                return Some(FrCaps {
                    day: None,
                    month: None,
                    jour: Some(&t[..5 + end]),
                    year,
                });
            }
        }
    }
    None
}

fn fr_normalize(v: &str) -> String {
    js_trim(&nfc(v)).to_string()
}

fn fr_decode(value: &str) -> Res<i64> {
    let t = fr_normalize(value);
    let Some(m) = fr_match(&t) else {
        return fail(
            "E-FORMAT",
            format!(
                "'{value}' is not a French Republican date (expected e.g. '10 Nivôse an VIII')."
            ),
        );
    };
    let year = from_roman(&m.year.to_ascii_uppercase())?;
    let doy = if let Some(jour) = m.jour {
        let folded = fr_fold(jour);
        let Some(idx) = FR_SANSCULOTTIDES.iter().position(|n| fr_fold(n) == folded) else {
            return fail(
                "E-FORMAT",
                format!("'{jour}' is not one of the sansculottides."),
            );
        };
        if idx == 5 && !fr_sextile(year) {
            return fail(
                "E-DATE-INVALID",
                format!(
                    "jour de la Révolution only exists in sextile years (III, VII, XI); an {} is not sextile.",
                    m.year
                ),
            );
        }
        360 + idx as i64
    } else {
        let d = m.day.unwrap_or("");
        let month_name = m.month.unwrap_or("");
        let day = if d.to_lowercase() == "1er" {
            1
        } else {
            num(d.as_bytes())
        };
        let folded = fr_fold(month_name);
        let Some(month) = FR_MONTHS.iter().position(|n| fr_fold(n) == folded) else {
            return fail(
                "E-FORMAT",
                format!("'{month_name}' is not a Republican month."),
            );
        };
        if !(1..=30).contains(&day) {
            return fail(
                "E-DATE-INVALID",
                format!(
                    "Republican months have exactly 30 days; {day} {} does not exist.",
                    FR_MONTHS[month]
                ),
            );
        }
        month as i64 * 30 + day - 1
    };
    let jdn = fr_year_start(year) + doy;
    fr_range_check(jdn, &format!("'{value}'"))?;
    Ok(jdn)
}

// ---------------------------------------------------------------------------
// Codec helpers
// ---------------------------------------------------------------------------

fn day_of_year(jdn: i64) -> i64 {
    jdn - j(jdn_to_gregorian(jdn).0, 1, 1) + 1
}

fn ordinal_to_jdn(y: i64, ddd: i64, src: &str, two_digit: bool) -> Res<i64> {
    let len = if is_gregorian_leap(y) { 366 } else { 365 };
    if ddd < 1 || ddd > len {
        let blame = if two_digit && ddd == 366 {
            format!(" ({y} is not a leap year; the two-digit year was assumed to mean {y} because Y2K remediation was descoped)")
        } else {
            String::new()
        };
        return fail(
            "E-DATE-INVALID",
            format!("'{src}': day {} of {y} does not exist{blame}.", pad(ddd, 3)),
        );
    }
    Ok(j(y, 1, 1) + ddd - 1)
}

fn two_digit_civil(yy: i64, m: i64, d: i64, src: &str) -> Res<i64> {
    let y = 1900 + yy;
    if !(1..=12).contains(&m) {
        return fail(
            "E-DATE-INVALID",
            format!("'{src}': month {} does not exist.", pad(m, 2)),
        );
    }
    if d < 1 || d > days_in_month(y, m, is_gregorian_leap) {
        let blame = if m == 2 && d == 29 {
            format!(
                " ({y} is not a leap year; two-digit year '{}' was assumed to mean {y}, no Y2K window configured)",
                pad(yy, 2)
            )
        } else {
            String::new()
        };
        return fail(
            "E-DATE-INVALID",
            format!(
                "'{src}': {y}-{}-{} does not exist{blame}.",
                pad(m, 2),
                pad(d, 2)
            ),
        );
    }
    Ok(j(y, m, d))
}

fn yy2(y: i64) -> String {
    pad(y % 100, 2)
}

const UNIX32_MAX: i64 = 2147483647;
const UNIX32_MIN: i64 = -2147483648;
const VMS_TICKS_PER_DAY: u64 = 864_000_000_000;

fn unix32_check(t: i64, src: &str) -> Res<()> {
    if t > UNIX32_MAX {
        return fail(
            "E-Y2038",
            format!("Y2038: {src} is {t} seconds after the epoch, which overflows a signed 32-bit time_t (max 2147483647 = 2038-01-19T03:14:07Z)."),
        );
    }
    if t < UNIX32_MIN {
        return fail(
            "E-Y2038",
            format!("Y1901: {src} is {t} seconds from the epoch, which underflows a signed 32-bit time_t (min -2147483648 = 1901-12-13T20:45:52Z)."),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Codec table
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Julian,
    Jdn,
    Mjd,
    Lilian,
    Yyddd,
    Cyyddd,
    Yyyyddd,
    Yymmdd,
    Mmddyy,
    Ddmmyy,
    Excel1900,
    Excel1904,
    Unix32,
    Vms,
    Comp3,
    Zoned,
    Roman,
    French,
}

/// Per-codec behaviour data, same order as [`FORMATS`]: `(codec, min, max, min_jdn, max_jdn)`.
const CODECS: [(Codec, &str, &str, i64, i64); 18] = [
    (
        Codec::Julian,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Jdn,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Mjd,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Lilian,
        "1582-10-15",
        "9999-12-31",
        j(1582, 10, 15),
        JDN_ISO_MAX,
    ),
    (
        Codec::Yyddd,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Cyyddd,
        "1900-01-01",
        "2899-12-31",
        j(1900, 1, 1),
        j(2899, 12, 31),
    ),
    (
        Codec::Yyyyddd,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Yymmdd,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Mmddyy,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Ddmmyy,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Excel1900,
        "1900-01-01",
        "9999-12-31",
        j(1900, 1, 1),
        JDN_ISO_MAX,
    ),
    (
        Codec::Excel1904,
        "1904-01-01",
        "9999-12-31",
        j(1904, 1, 1),
        JDN_ISO_MAX,
    ),
    (
        Codec::Unix32,
        "1901-12-13T20:45:52Z",
        "2038-01-19T03:14:07Z",
        j(1901, 12, 13),
        j(2038, 1, 19),
    ),
    (
        Codec::Vms,
        "1858-11-17T00:00:00Z",
        "9999-12-31T23:59:59.9999999Z",
        JDN_MJD_EPOCH,
        JDN_ISO_MAX,
    ),
    (
        Codec::Comp3,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Zoned,
        "0001-01-01",
        "9999-12-31",
        JDN_ISO_MIN,
        JDN_ISO_MAX,
    ),
    (
        Codec::Roman,
        "0001-01-01",
        "3999-12-31",
        JDN_ISO_MIN,
        j(3999, 12, 31),
    ),
    (Codec::French, "1792-09-22", "1805-12-31", FR_EPOCH, FR_LAST),
];

/// Ordered list of supported formats (same order and texts as JS `FORMATS`).
pub const FORMATS: &[DateFormatInfo] = &[
    DateFormatInfo {
        id: "julian",
        name: "Proleptic Julian calendar date",
        example: "JULIAN 1999-12-18",
        description: "The calendar Julius Caesar shipped in 46 BC: leap year every 4 years, no exceptions. Runs 13 days behind Gregorian from 1900-03-01 to 2100-02-28. Rendered as 'JULIAN YYYY-MM-DD'.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "jdn",
        name: "Julian Day Number",
        example: "2451544",
        description: "Integer count of days since noon, 1 January 4713 BC (proleptic Julian), as beloved by astronomers. 2000-01-01 = 2451545.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "mjd",
        name: "Modified Julian Date",
        example: "51543",
        description: "JDN − 2400001: day 0 is 1858-11-17, chosen by the Smithsonian so satellite orbits fit in fewer punched-card columns. Negative before 1858.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "lilian",
        name: "Lilian day number (IBM LE CEEDAYS)",
        example: "152384",
        description: "Days since the Gregorian reform; day 1 = Friday 1582-10-15, as returned by IBM Language Environment CEEDAYS. Pre-reform dates are rejected, just like on z/OS.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "yyddd",
        name: "Mainframe 'Julian' YYDDD",
        example: "99365",
        description: "Two-digit year + day-of-year, as punched by every 1970s batch job that called it 'Julian'. The century is discarded on encode and always assumed to be 19xx on decode.",
        lossy: true,
        y2k_broken: true,
        datetime: false,
    },
    DateFormatInfo {
        id: "cyyddd",
        name: "JD Edwards CYYDDD",
        example: "099365",
        description: "JD Edwards World/EnterpriseOne date: C = century − 19 (0 = 19xx, 1 = 20xx), YY, DDD. Y2K-compliant until 2899. Emitted as 6 digits; the 5-digit form JDE stores numerically for 19xx is accepted on decode.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "yyyyddd",
        name: "Ordinal YYYYDDD",
        example: "1999365",
        description: "Four-digit year + day-of-year (ISO 8601 ordinal date without the hyphen), the Y2K remediation nobody budgeted for.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "yymmdd",
        name: "YYMMDD (no Y2K window)",
        example: "991231",
        description: "Six digits, two of which used to be the century. Always decodes to 19xx: 2000-01-01 → '000101' → 1900-01-01.",
        lossy: true,
        y2k_broken: true,
        datetime: false,
    },
    DateFormatInfo {
        id: "mmddyy",
        name: "MMDDYY (US, no Y2K window)",
        example: "123199",
        description: "The American order, for maximum ambiguity with DDMMYY. Always decodes to 19xx.",
        lossy: true,
        y2k_broken: true,
        datetime: false,
    },
    DateFormatInfo {
        id: "ddmmyy",
        name: "DDMMYY (European, no Y2K window)",
        example: "311299",
        description: "The European order. Indistinguishable from MMDDYY for the first 12 days of every month. Always decodes to 19xx.",
        lossy: true,
        y2k_broken: true,
        datetime: false,
    },
    DateFormatInfo {
        id: "excel1900",
        name: "Excel 1900 date system serial",
        example: "36525",
        description: "Lotus 1-2-3-compatible serial: 1 = 1900-01-01, and serial 60 is the non-existent 1900-02-29, so every serial from 61 (1900-03-01) onward is one higher than the true day count. Bug preserved for compatibility since 1983.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "excel1904",
        name: "Excel 1904 date system serial (Mac)",
        example: "35063",
        description: "Classic Mac Excel: 0 = 1904-01-01, sidestepping the Lotus bug by ignoring the first four years entirely. Copy-paste between workbooks silently shifts dates by 1462 days.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "unix32",
        name: "Unix time, signed 32-bit",
        example: "946684799",
        description: "Seconds since 1970-01-01T00:00:00Z in a signed 32-bit time_t. Y2K-proof, Y2038-doomed: 2038-01-19T03:14:08Z overflows. Sub-second precision is truncated.",
        lossy: false,
        y2k_broken: false,
        datetime: true,
    },
    DateFormatInfo {
        id: "vms",
        name: "OpenVMS 64-bit system time",
        example: "44534015990000000",
        description: "Unsigned count of 100-nanosecond ticks since 1858-11-17T00:00:00 (the MJD epoch), as a decimal string. Negative quadwords are VMS delta times, not absolute times, and are refused.",
        lossy: false,
        y2k_broken: false,
        datetime: true,
    },
    DateFormatInfo {
        id: "comp3",
        name: "COBOL PIC S9(6) COMP-3 YYMMDD",
        example: "0991231C",
        description: "YYMMDD as packed BCD with a leading pad nibble and sign nibble C, 4 bytes in hex: 1999-12-31 = 0991231C. Two-digit year, decodes to 19xx. Sign F (unsigned) also accepted; D (negative) is refused.",
        lossy: true,
        y2k_broken: true,
        datetime: false,
    },
    DateFormatInfo {
        id: "ebcdic-zoned",
        name: "EBCDIC zoned decimal CCYYMMDD",
        example: "F1F9F9F9F1F2F3C1",
        description: "CCYYMMDD as 8 EBCDIC zoned-decimal bytes in hex: zone F on every digit except the last, which carries sign zone C. 1999-12-31 = F1F9F9F9F1F2F3C1.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "roman",
        name: "Roman numeral date",
        example: "MCMXCIX-XII-XXXI",
        description: "Year-month-day in canonical Roman numerals, hyphen-separated: MCMXCIX-XII-XXXI. (The X-Client-Date-Roman header uses dots; this format uses hyphens.)",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
    DateFormatInfo {
        id: "french-republican",
        name: "French Republican calendar",
        example: "18 Brumaire an VIII",
        description: "Twelve 30-day months plus sansculottides, years in Roman numerals from 1 Vendémiaire an I (1792-09-22) to 10 Nivôse an XIV (1805-12-31). Sextile years are the historically observed III, VII, XI (N mod 4 = 3), not Romme's unenacted rule.",
        lossy: false,
        y2k_broken: false,
        datetime: false,
    },
];

/// Supported range `(min, max)` of format `id` as ISO strings (JS `FORMATS[i].range`).
pub fn format_range(id: &str) -> Option<(&'static str, &'static str)> {
    FORMATS
        .iter()
        .position(|f| f.id == id)
        .map(|i| (CODECS[i].1, CODECS[i].2))
}

#[derive(Clone, Copy)]
struct Fmt {
    info: &'static DateFormatInfo,
    codec: Codec,
    min_jdn: i64,
    max_jdn: i64,
}

fn codec_for(id: &str) -> Res<Fmt> {
    match FORMATS.iter().position(|f| f.id == id) {
        Some(i) => Ok(Fmt {
            info: &FORMATS[i],
            codec: CODECS[i].0,
            min_jdn: CODECS[i].3,
            max_jdn: CODECS[i].4,
        }),
        None => {
            let ids: Vec<&str> = FORMATS.iter().map(|f| f.id).collect();
            fail(
                "E-FORMAT-UNKNOWN",
                format!(
                    "Unknown esoteric date format '{id}'. Supported: {}.",
                    ids.join(", ")
                ),
            )
        }
    }
}

fn range_error(c: Codec, iso: &str) -> Option<String> {
    Some(match c {
        Codec::Lilian => format!("Lilian day numbers start at 1 = 1582-10-15; {iso} predates the Gregorian reform and is rejected by CEEDAYS."),
        Codec::Cyyddd => format!("JD Edwards CYYDDD has a single century digit (0 = 19xx .. 9 = 28xx); {iso} is outside 1900-01-01..2899-12-31."),
        Codec::Excel1900 => format!("Excel's 1900 date system starts at serial 1 = 1900-01-01; {iso} would need serial 0 or below, which Excel displays as '########'."),
        Codec::Excel1904 => format!("Excel's 1904 date system starts at serial 0 = 1904-01-01; {iso} predates it (negative serials are not supported)."),
        Codec::Vms => format!("VMS absolute time starts at 17-NOV-1858 00:00:00.00; {iso} would be a negative quadword, which VMS interprets as a delta time."),
        Codec::Roman => format!("{iso}: Roman numerals stop at MMMCMXCIX (3999); 4000 needs a vinculum, which is not in EBCDIC."),
        Codec::French => match parse_iso(iso).and_then(|p| fr_range_check(p.jdn, iso)) {
            Err(e) => e.message,
            Ok(()) => format!("{iso} is outside 1792-09-22..1805-12-31."),
        },
        _ => return None,
    })
}

fn encode_date(c: Codec, jdn: i64) -> Res<String> {
    let (y, m, d) = jdn_to_gregorian(jdn);
    Ok(match c {
        Codec::Julian => {
            let (y, m, d) = jdn_to_julian(jdn);
            format!("JULIAN {}-{}-{}", pad(y, 4), pad(m, 2), pad(d, 2))
        }
        Codec::Jdn => jdn.to_string(),
        Codec::Mjd => (jdn - JDN_MJD_EPOCH).to_string(),
        Codec::Lilian => (jdn - JDN_LILIAN_DAY0).to_string(),
        Codec::Yyddd => format!("{}{}", yy2(y), pad(day_of_year(jdn), 3)),
        Codec::Cyyddd => format!(
            "{}{}{}",
            fdiv(y, 100) - 19,
            yy2(y),
            pad(day_of_year(jdn), 3)
        ),
        Codec::Yyyyddd => format!("{}{}", pad(y, 4), pad(day_of_year(jdn), 3)),
        Codec::Yymmdd => format!("{}{}{}", yy2(y), pad(m, 2), pad(d, 2)),
        Codec::Mmddyy => format!("{}{}{}", pad(m, 2), pad(d, 2), yy2(y)),
        Codec::Ddmmyy => format!("{}{}{}", pad(d, 2), pad(m, 2), yy2(y)),
        Codec::Excel1900 => {
            let serial = if jdn < j(1900, 3, 1) {
                jdn - j(1899, 12, 31)
            } else {
                jdn - j(1899, 12, 30)
            };
            serial.to_string()
        }
        Codec::Excel1904 => (jdn - j(1904, 1, 1)).to_string(),
        Codec::Comp3 => format!("0{}{}{}C", yy2(y), pad(m, 2), pad(d, 2)),
        Codec::Zoned => {
            let digits = format!("{}{}{}", pad(y, 4), pad(m, 2), pad(d, 2));
            let mut out = String::with_capacity(16);
            for (i, ch) in digits.chars().enumerate() {
                out.push(if i == 7 { 'C' } else { 'F' });
                out.push(ch);
            }
            out
        }
        Codec::Roman => format!("{}-{}-{}", to_roman(y)?, to_roman(m)?, to_roman(d)?),
        Codec::French => fr_encode(jdn)?,
        Codec::Unix32 | Codec::Vms => {
            return encode_datetime(
                c,
                Parts {
                    jdn,
                    sec: 0,
                    ticks: 0,
                },
                "",
            )
        }
    })
}

fn encode_datetime(c: Codec, p: Parts, src: &str) -> Res<String> {
    match c {
        Codec::Unix32 => {
            let t = (p.jdn - JDN_UNIX_EPOCH) * 86400 + p.sec;
            unix32_check(t, src)?;
            Ok(t.to_string())
        }
        _ => {
            let t = i128::from(p.jdn - JDN_MJD_EPOCH) * i128::from(VMS_TICKS_PER_DAY)
                + i128::from(p.sec) * 10_000_000
                + i128::from(p.ticks);
            Ok(t.to_string())
        }
    }
}

enum Decoded {
    Date(i64),
    DateTime(Parts),
}

/// Lexical check (the JS `pattern`), applied to the normalised value.
fn pattern_matches(c: Codec, v: &str) -> bool {
    let b = v.as_bytes();
    let digits_n = |n: usize| b.len() == n && is_digits(b);
    // ^[1-9]\d{0,max}$
    let positive = |b: &[u8], max_rest: usize| {
        !b.is_empty() && b.len() <= max_rest + 1 && is_digits(b) && b[0] != b'0'
    };
    match c {
        Codec::Julian => {
            b.len() == 17 && b.starts_with(b"JULIAN ") && iso_date_prefix(&b[7..]).is_some()
        }
        Codec::Jdn => b.len() == 7 && positive(b, 6),
        Codec::Mjd => b == b"0" || positive(b.strip_prefix(b"-").unwrap_or(b), 6),
        Codec::Lilian | Codec::Excel1900 => positive(b, 6),
        Codec::Excel1904 => b == b"0" || positive(b, 6),
        Codec::Unix32 => b == b"0" || positive(b.strip_prefix(b"-").unwrap_or(b), 9),
        Codec::Vms => b == b"0" || positive(b, 18),
        Codec::Yyddd => digits_n(5),
        Codec::Cyyddd => digits_n(5) || digits_n(6),
        Codec::Yyyyddd => digits_n(7),
        Codec::Yymmdd | Codec::Mmddyy | Codec::Ddmmyy => digits_n(6),
        Codec::Comp3 => {
            b.len() == 8 && b[0] == b'0' && is_digits(&b[1..7]) && b[7].is_ascii_hexdigit()
        }
        Codec::Zoned => {
            b.len() == 16
                && (0..7)
                    .all(|i| b[2 * i].eq_ignore_ascii_case(&b'F') && b[2 * i + 1].is_ascii_digit())
                && b[14].is_ascii_hexdigit()
                && b[15].is_ascii_digit()
        }
        Codec::Roman => {
            let parts: Vec<&[u8]> = b.split(|&c| c == b'-').collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.iter().all(|&c| is_roman_upper(c)))
        }
        Codec::French => fr_match(v).is_some(),
    }
}

fn normalize(c: Codec, v: &str) -> String {
    if c == Codec::French {
        fr_normalize(v)
    } else {
        v.to_string()
    }
}

/// Decode a value that already passed [`pattern_matches`].
fn decode(c: Codec, v: &str) -> Res<Decoded> {
    let b = v.as_bytes();
    let n = |r: std::ops::Range<usize>| num(&b[r]);
    let date = |jdn: Res<i64>| jdn.map(Decoded::Date);
    match c {
        Codec::Julian => {
            let (y, mo, d) = (n(7..11), n(12..14), n(15..17));
            if y < 1 {
                return fail(
                    "E-DATE-RANGE",
                    format!("'{v}': Julian year 0000 is not supported."),
                );
            }
            if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo, is_julian_leap) {
                return fail(
                    "E-DATE-INVALID",
                    format!("'{v}' does not exist in the Julian calendar."),
                );
            }
            date(Ok(julian_to_jdn(y, mo, d)))
        }
        Codec::Jdn => date(Ok(num(b))),
        Codec::Mjd => {
            let x = match b.strip_prefix(b"-") {
                Some(rest) => -num(rest),
                None => num(b),
            };
            date(Ok(x + JDN_MJD_EPOCH))
        }
        Codec::Lilian => date(Ok(num(b) + JDN_LILIAN_DAY0)),
        Codec::Yyddd => date(ordinal_to_jdn(1900 + n(0..2), n(2..5), v, true)),
        Codec::Cyyddd => {
            let (cc, rest) = if b.len() == 6 { (n(0..1), 1) } else { (0, 0) };
            date(ordinal_to_jdn(
                1900 + 100 * cc + n(rest..rest + 2),
                n(rest + 2..rest + 5),
                v,
                false,
            ))
        }
        Codec::Yyyyddd => {
            if n(0..4) < 1 {
                return fail(
                    "E-DATE-RANGE",
                    format!("'{v}': year 0000 is not supported."),
                );
            }
            date(ordinal_to_jdn(n(0..4), n(4..7), v, false))
        }
        Codec::Yymmdd => date(two_digit_civil(n(0..2), n(2..4), n(4..6), v)),
        Codec::Mmddyy => date(two_digit_civil(n(4..6), n(0..2), n(2..4), v)),
        Codec::Ddmmyy => date(two_digit_civil(n(4..6), n(2..4), n(0..2), v)),
        Codec::Excel1900 => {
            let s = num(b);
            if s == 60 {
                return fail("E-EXCEL-PHANTOM", "Excel 1900 serial 60 is 1900-02-29, a date that never existed (1900 is not a leap year; Lotus 1-2-3 bug, preserved by Microsoft for compatibility).".to_string());
            }
            date(Ok(if s < 60 {
                j(1899, 12, 31) + s
            } else {
                j(1899, 12, 30) + s
            }))
        }
        Codec::Excel1904 => date(Ok(num(b) + j(1904, 1, 1))),
        Codec::Unix32 => {
            let t = match b.strip_prefix(b"-") {
                Some(rest) => -num(rest),
                None => num(b),
            };
            unix32_check(t, &format!("'{v}'"))?;
            Ok(Decoded::DateTime(Parts {
                jdn: JDN_UNIX_EPOCH + fdiv(t, 86400),
                sec: modp(t, 86400),
                ticks: 0,
            }))
        }
        Codec::Vms => {
            let t: u64 = b.iter().fold(0u64, |acc, &c| {
                acc.saturating_mul(10).saturating_add(u64::from(c - b'0'))
            });
            let days = t / VMS_TICKS_PER_DAY;
            let rem = t % VMS_TICKS_PER_DAY;
            let jdn = days as i64 + JDN_MJD_EPOCH;
            if jdn > JDN_ISO_MAX {
                return fail("E-DATE-RANGE", format!("VMS time {v} is after 9999-12-31; API MYSTIFIER's ISO profile ends there (OpenVMS itself lasts until 31-JUL-31086)."));
            }
            Ok(Decoded::DateTime(Parts {
                jdn,
                sec: (rem / 10_000_000) as i64,
                ticks: (rem % 10_000_000) as i64,
            }))
        }
        Codec::Comp3 => {
            let sign = b[7].to_ascii_uppercase() as char;
            if sign == 'D' || sign == 'B' {
                return fail("E-COMP3-SIGN", format!("'{v}': sign nibble {sign} marks a negative packed decimal; dates cannot be negative."));
            }
            if !"ACEF".contains(sign) {
                return fail(
                    "E-COMP3-SIGN",
                    format!(
                        "'{v}': '{sign}' is not a valid COMP-3 sign nibble (S0C7 data exception)."
                    ),
                );
            }
            date(two_digit_civil(n(1..3), n(3..5), n(5..7), v))
        }
        Codec::Zoned => {
            let zone = b[14].to_ascii_uppercase() as char;
            if zone == 'D' || zone == 'B' {
                return fail("E-ZONED-SIGN", format!("'{v}': sign zone {zone} marks a negative zoned decimal; dates cannot be negative."));
            }
            if !"ACEF".contains(zone) {
                return fail("E-ZONED-SIGN", format!("'{v}': '{zone}' is not a valid zoned-decimal sign zone (S0C7 data exception)."));
            }
            let digits: Vec<u8> = (0..7).map(|i| b[2 * i + 1]).chain([b[15]]).collect();
            let (y, mo, d) = (num(&digits[0..4]), num(&digits[4..6]), num(&digits[6..8]));
            if y < 1 {
                return fail(
                    "E-DATE-RANGE",
                    format!("'{v}': year 0000 is not supported."),
                );
            }
            check_gregorian(y, mo, d, v)?;
            date(Ok(j(y, mo, d)))
        }
        Codec::Roman => {
            let mut it = v.split('-');
            let y = from_roman(it.next().unwrap_or(""))?;
            let mo = from_roman(it.next().unwrap_or(""))?;
            let d = from_roman(it.next().unwrap_or(""))?;
            check_gregorian(y, mo, d, v)?;
            date(Ok(j(y, mo, d)))
        }
        Codec::French => date(fr_decode(v)),
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Encode an ISO date (`YYYY-MM-DD`) or datetime (`YYYY-MM-DDTHH:MM:SS[.f](Z|±HH:MM)`)
/// in format `id`. Date-only formats drop the time of day (after normalising to UTC);
/// datetime formats treat a date as 00:00:00Z. COMP-3 / EBCDIC results are uppercase hex.
pub fn to_format(iso: &str, id: &str) -> Result<String, EsotericDateError> {
    let c = codec_for(id)?;
    let p = parse_iso(iso)?;
    if c.info.datetime {
        if p.jdn < c.min_jdn {
            if let Some(msg) = range_error(c.codec, iso) {
                return fail("E-DATE-RANGE", msg);
            }
        }
        return encode_datetime(c.codec, p, iso);
    }
    if p.jdn < c.min_jdn || p.jdn > c.max_jdn {
        let msg = range_error(c.codec, iso).unwrap_or_else(|| {
            let (min, max) = format_range(c.info.id).unwrap_or(("", ""));
            format!(
                "{} cannot represent {iso}: supported range is {min}..{max}.",
                c.info.name
            )
        });
        return fail("E-DATE-RANGE", msg);
    }
    encode_date(c.codec, p.jdn)
}

/// Decode `value` from format `id`. Returns `YYYY-MM-DD` for date formats and
/// `YYYY-MM-DDTHH:MM:SSZ` (with `.fffffff` when sub-second ticks are present) for
/// datetime formats.
pub fn from_format(value: &str, id: &str) -> Result<String, EsotericDateError> {
    let c = codec_for(id)?;
    let v = normalize(c.codec, value);
    if !pattern_matches(c.codec, &v) {
        return fail(
            "E-FORMAT",
            format!(
                "'{value}' is not a valid {} value (example: {}).",
                c.info.name, c.info.example
            ),
        );
    }
    match decode(c.codec, &v)? {
        Decoded::DateTime(p) => date_time_to_iso(p),
        Decoded::Date(jdn) => jdn_to_iso(jdn),
    }
}

/// True if `value` has the lexical shape of format `id` (it may still fail to decode).
pub fn matches_format(value: &str, id: &str) -> Result<bool, EsotericDateError> {
    let c = codec_for(id)?;
    Ok(pattern_matches(c.codec, &normalize(c.codec, value)))
}

fn walk(node: &JsonValue, path: &str, visit: &mut dyn FnMut(&str, &str) -> String) -> JsonValue {
    match node {
        JsonValue::String(s) => JsonValue::String(visit(s, path)),
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, x)| walk(x, &format!("{path}[{i}]"), visit))
                .collect(),
        ),
        JsonValue::Object(entries) => JsonValue::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), walk(v, &format!("{path}.{k}"), visit)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Deep-walk a JSON value; every string that looks like an ISO date / datetime is
/// replaced by its encoding in format `id`. Strings that look like ISO but are invalid
/// or out of the format's range are left unchanged and listed in `skipped`.
/// Non-string scalars are never touched. Fails only for an unknown format.
pub fn transcode_json(v: &JsonValue, id: &str) -> Result<Transcoded, EsotericDateError> {
    codec_for(id)?;
    let mut converted = 0;
    let mut skipped = Vec::new();
    let value = walk(v, "$", &mut |s, path| {
        if !looks_like_iso(s) {
            return s.to_string();
        }
        match to_format(s, id) {
            Ok(r) => {
                converted += 1;
                r
            }
            Err(e) => {
                skipped.push((path.to_string(), s.to_string(), e.message));
                s.to_string()
            }
        }
    });
    Ok(Transcoded {
        value,
        converted,
        skipped,
    })
}

/// Reverse of [`transcode_json`]: every **string** with the lexical shape of format `id`
/// is decoded back to ISO. Strings of the right shape that fail to decode (Excel serial
/// 60, `000229` ...) are left unchanged and listed in `skipped`; anything else, including
/// JSON numbers, is left alone (exactly like the JS walker, which only visits strings).
/// Purely numeric formats (jdn, excel1900, unix32 ...) claim any matching digit string.
pub fn untranscode_json(v: &JsonValue, id: &str) -> Result<Transcoded, EsotericDateError> {
    let c = codec_for(id)?;
    let mut converted = 0;
    let mut skipped = Vec::new();
    let value = walk(v, "$", &mut |s, path| {
        if !pattern_matches(c.codec, &normalize(c.codec, s)) {
            return s.to_string();
        }
        match from_format(s, id) {
            Ok(r) => {
                converted += 1;
                r
            }
            Err(e) => {
                skipped.push((path.to_string(), s.to_string(), e.message));
                s.to_string()
            }
        }
    });
    Ok(Transcoded {
        value,
        converted,
        skipped,
    })
}

/// Demonstrate the millennium rollover in format `id` (JS defaults: `"1999-12-31"`,
/// `"yymmdd"`): take `value` (an ISO date/datetime or a value already encoded in `id`),
/// encode it and the following day, decode both back, and report how many days the
/// format thinks elapsed overnight.
///
/// Fails (like the JS throwing) for an unknown format, an undecodable `value`, or a
/// day after 9999-12-31.
pub fn y2k_rollover(value: &str, id: &str) -> Result<RolloverReport, EsotericDateError> {
    let c = codec_for(id)?;
    let p = if looks_like_iso(value) {
        parse_iso(value)?
    } else {
        parse_iso(&from_format(value, id)?)?
    };
    let next_iso = if c.info.datetime {
        date_time_to_iso(Parts {
            jdn: p.jdn + 1,
            ..p
        })?
    } else {
        jdn_to_iso(p.jdn + 1)?
    };
    let leg = |iso: String| {
        let mut r = RolloverLeg {
            iso,
            encoded: None,
            decoded: None,
            error: None,
        };
        match to_format(&r.iso, id) {
            Ok(enc) => {
                match from_format(&enc, id) {
                    Ok(dec) => r.decoded = Some(dec),
                    Err(e) => r.error = Some(e.message),
                }
                r.encoded = Some(enc);
            }
            Err(e) => r.error = Some(e.message),
        }
        r
    };
    let before = leg(if c.info.datetime {
        date_time_to_iso(p)?
    } else {
        jdn_to_iso(p.jdn)?
    });
    let after = leg(next_iso);
    let elapsed_days = match (&before.decoded, &after.decoded) {
        (Some(b), Some(a)) => Some(parse_iso(a)?.jdn - parse_iso(b)?.jdn),
        _ => None,
    };
    let survived = elapsed_days == Some(1) && after.decoded.as_deref() == Some(after.iso.as_str());
    let name = c.info.name;
    let be = before.encoded.as_deref().unwrap_or("null");
    let ae = after.encoded.as_deref().unwrap_or("null");
    let verdict = if survived {
        format!("{name} survived: {be} -> {ae} is one day.")
    } else if let Some(days) = elapsed_days {
        format!(
            "{name} rolled over: {be} -> {ae} decodes as {}, i.e. {days} days elapsed overnight.",
            after.decoded.as_deref().unwrap_or("null")
        )
    } else {
        let err = before
            .error
            .as_deref()
            .filter(|e| !e.is_empty())
            .or(after.error.as_deref())
            .unwrap_or("null");
        format!("{name} failed: {err}")
    };
    Ok(RolloverReport {
        format: id.to_string(),
        y2k: if c.info.y2k_broken { "broken" } else { "ok" },
        before,
        after,
        elapsed_days,
        survived,
        verdict,
    })
}

// ---------------------------------------------------------------------------
// NFC tables (generated from Node 22 / ICU `String.prototype.normalize`)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
mod nfc_tables {
    /// Canonical primary composites `(starter, mark, composite)`, sorted by `(starter, mark)`.
    pub(super) const PAIRS: &[(u32, u32, u32)] = &[
        (0x3C,0x338,0x226E), (0x3D,0x338,0x2260), (0x3E,0x338,0x226F), (0x41,0x300,0xC0),
        (0x41,0x301,0xC1), (0x41,0x302,0xC2), (0x41,0x303,0xC3), (0x41,0x304,0x100),
        (0x41,0x306,0x102), (0x41,0x307,0x226), (0x41,0x308,0xC4), (0x41,0x309,0x1EA2),
        (0x41,0x30A,0xC5), (0x41,0x30C,0x1CD), (0x41,0x30F,0x200), (0x41,0x311,0x202),
        (0x41,0x323,0x1EA0), (0x41,0x325,0x1E00), (0x41,0x328,0x104), (0x42,0x307,0x1E02),
        (0x42,0x323,0x1E04), (0x42,0x331,0x1E06), (0x43,0x301,0x106), (0x43,0x302,0x108),
        (0x43,0x307,0x10A), (0x43,0x30C,0x10C), (0x43,0x327,0xC7), (0x44,0x307,0x1E0A),
        (0x44,0x30C,0x10E), (0x44,0x323,0x1E0C), (0x44,0x327,0x1E10), (0x44,0x32D,0x1E12),
        (0x44,0x331,0x1E0E), (0x45,0x300,0xC8), (0x45,0x301,0xC9), (0x45,0x302,0xCA),
        (0x45,0x303,0x1EBC), (0x45,0x304,0x112), (0x45,0x306,0x114), (0x45,0x307,0x116),
        (0x45,0x308,0xCB), (0x45,0x309,0x1EBA), (0x45,0x30C,0x11A), (0x45,0x30F,0x204),
        (0x45,0x311,0x206), (0x45,0x323,0x1EB8), (0x45,0x327,0x228), (0x45,0x328,0x118),
        (0x45,0x32D,0x1E18), (0x45,0x330,0x1E1A), (0x46,0x307,0x1E1E), (0x47,0x301,0x1F4),
        (0x47,0x302,0x11C), (0x47,0x304,0x1E20), (0x47,0x306,0x11E), (0x47,0x307,0x120),
        (0x47,0x30C,0x1E6), (0x47,0x327,0x122), (0x48,0x302,0x124), (0x48,0x307,0x1E22),
        (0x48,0x308,0x1E26), (0x48,0x30C,0x21E), (0x48,0x323,0x1E24), (0x48,0x327,0x1E28),
        (0x48,0x32E,0x1E2A), (0x49,0x300,0xCC), (0x49,0x301,0xCD), (0x49,0x302,0xCE),
        (0x49,0x303,0x128), (0x49,0x304,0x12A), (0x49,0x306,0x12C), (0x49,0x307,0x130),
        (0x49,0x308,0xCF), (0x49,0x309,0x1EC8), (0x49,0x30C,0x1CF), (0x49,0x30F,0x208),
        (0x49,0x311,0x20A), (0x49,0x323,0x1ECA), (0x49,0x328,0x12E), (0x49,0x330,0x1E2C),
        (0x4A,0x302,0x134), (0x4B,0x301,0x1E30), (0x4B,0x30C,0x1E8), (0x4B,0x323,0x1E32),
        (0x4B,0x327,0x136), (0x4B,0x331,0x1E34), (0x4C,0x301,0x139), (0x4C,0x30C,0x13D),
        (0x4C,0x323,0x1E36), (0x4C,0x327,0x13B), (0x4C,0x32D,0x1E3C), (0x4C,0x331,0x1E3A),
        (0x4D,0x301,0x1E3E), (0x4D,0x307,0x1E40), (0x4D,0x323,0x1E42), (0x4E,0x300,0x1F8),
        (0x4E,0x301,0x143), (0x4E,0x303,0xD1), (0x4E,0x307,0x1E44), (0x4E,0x30C,0x147),
        (0x4E,0x323,0x1E46), (0x4E,0x327,0x145), (0x4E,0x32D,0x1E4A), (0x4E,0x331,0x1E48),
        (0x4F,0x300,0xD2), (0x4F,0x301,0xD3), (0x4F,0x302,0xD4), (0x4F,0x303,0xD5),
        (0x4F,0x304,0x14C), (0x4F,0x306,0x14E), (0x4F,0x307,0x22E), (0x4F,0x308,0xD6),
        (0x4F,0x309,0x1ECE), (0x4F,0x30B,0x150), (0x4F,0x30C,0x1D1), (0x4F,0x30F,0x20C),
        (0x4F,0x311,0x20E), (0x4F,0x31B,0x1A0), (0x4F,0x323,0x1ECC), (0x4F,0x328,0x1EA),
        (0x50,0x301,0x1E54), (0x50,0x307,0x1E56), (0x52,0x301,0x154), (0x52,0x307,0x1E58),
        (0x52,0x30C,0x158), (0x52,0x30F,0x210), (0x52,0x311,0x212), (0x52,0x323,0x1E5A),
        (0x52,0x327,0x156), (0x52,0x331,0x1E5E), (0x53,0x301,0x15A), (0x53,0x302,0x15C),
        (0x53,0x307,0x1E60), (0x53,0x30C,0x160), (0x53,0x323,0x1E62), (0x53,0x326,0x218),
        (0x53,0x327,0x15E), (0x54,0x307,0x1E6A), (0x54,0x30C,0x164), (0x54,0x323,0x1E6C),
        (0x54,0x326,0x21A), (0x54,0x327,0x162), (0x54,0x32D,0x1E70), (0x54,0x331,0x1E6E),
        (0x55,0x300,0xD9), (0x55,0x301,0xDA), (0x55,0x302,0xDB), (0x55,0x303,0x168),
        (0x55,0x304,0x16A), (0x55,0x306,0x16C), (0x55,0x308,0xDC), (0x55,0x309,0x1EE6),
        (0x55,0x30A,0x16E), (0x55,0x30B,0x170), (0x55,0x30C,0x1D3), (0x55,0x30F,0x214),
        (0x55,0x311,0x216), (0x55,0x31B,0x1AF), (0x55,0x323,0x1EE4), (0x55,0x324,0x1E72),
        (0x55,0x328,0x172), (0x55,0x32D,0x1E76), (0x55,0x330,0x1E74), (0x56,0x303,0x1E7C),
        (0x56,0x323,0x1E7E), (0x57,0x300,0x1E80), (0x57,0x301,0x1E82), (0x57,0x302,0x174),
        (0x57,0x307,0x1E86), (0x57,0x308,0x1E84), (0x57,0x323,0x1E88), (0x58,0x307,0x1E8A),
        (0x58,0x308,0x1E8C), (0x59,0x300,0x1EF2), (0x59,0x301,0xDD), (0x59,0x302,0x176),
        (0x59,0x303,0x1EF8), (0x59,0x304,0x232), (0x59,0x307,0x1E8E), (0x59,0x308,0x178),
        (0x59,0x309,0x1EF6), (0x59,0x323,0x1EF4), (0x5A,0x301,0x179), (0x5A,0x302,0x1E90),
        (0x5A,0x307,0x17B), (0x5A,0x30C,0x17D), (0x5A,0x323,0x1E92), (0x5A,0x331,0x1E94),
        (0x61,0x300,0xE0), (0x61,0x301,0xE1), (0x61,0x302,0xE2), (0x61,0x303,0xE3),
        (0x61,0x304,0x101), (0x61,0x306,0x103), (0x61,0x307,0x227), (0x61,0x308,0xE4),
        (0x61,0x309,0x1EA3), (0x61,0x30A,0xE5), (0x61,0x30C,0x1CE), (0x61,0x30F,0x201),
        (0x61,0x311,0x203), (0x61,0x323,0x1EA1), (0x61,0x325,0x1E01), (0x61,0x328,0x105),
        (0x62,0x307,0x1E03), (0x62,0x323,0x1E05), (0x62,0x331,0x1E07), (0x63,0x301,0x107),
        (0x63,0x302,0x109), (0x63,0x307,0x10B), (0x63,0x30C,0x10D), (0x63,0x327,0xE7),
        (0x64,0x307,0x1E0B), (0x64,0x30C,0x10F), (0x64,0x323,0x1E0D), (0x64,0x327,0x1E11),
        (0x64,0x32D,0x1E13), (0x64,0x331,0x1E0F), (0x65,0x300,0xE8), (0x65,0x301,0xE9),
        (0x65,0x302,0xEA), (0x65,0x303,0x1EBD), (0x65,0x304,0x113), (0x65,0x306,0x115),
        (0x65,0x307,0x117), (0x65,0x308,0xEB), (0x65,0x309,0x1EBB), (0x65,0x30C,0x11B),
        (0x65,0x30F,0x205), (0x65,0x311,0x207), (0x65,0x323,0x1EB9), (0x65,0x327,0x229),
        (0x65,0x328,0x119), (0x65,0x32D,0x1E19), (0x65,0x330,0x1E1B), (0x66,0x307,0x1E1F),
        (0x67,0x301,0x1F5), (0x67,0x302,0x11D), (0x67,0x304,0x1E21), (0x67,0x306,0x11F),
        (0x67,0x307,0x121), (0x67,0x30C,0x1E7), (0x67,0x327,0x123), (0x68,0x302,0x125),
        (0x68,0x307,0x1E23), (0x68,0x308,0x1E27), (0x68,0x30C,0x21F), (0x68,0x323,0x1E25),
        (0x68,0x327,0x1E29), (0x68,0x32E,0x1E2B), (0x68,0x331,0x1E96), (0x69,0x300,0xEC),
        (0x69,0x301,0xED), (0x69,0x302,0xEE), (0x69,0x303,0x129), (0x69,0x304,0x12B),
        (0x69,0x306,0x12D), (0x69,0x308,0xEF), (0x69,0x309,0x1EC9), (0x69,0x30C,0x1D0),
        (0x69,0x30F,0x209), (0x69,0x311,0x20B), (0x69,0x323,0x1ECB), (0x69,0x328,0x12F),
        (0x69,0x330,0x1E2D), (0x6A,0x302,0x135), (0x6A,0x30C,0x1F0), (0x6B,0x301,0x1E31),
        (0x6B,0x30C,0x1E9), (0x6B,0x323,0x1E33), (0x6B,0x327,0x137), (0x6B,0x331,0x1E35),
        (0x6C,0x301,0x13A), (0x6C,0x30C,0x13E), (0x6C,0x323,0x1E37), (0x6C,0x327,0x13C),
        (0x6C,0x32D,0x1E3D), (0x6C,0x331,0x1E3B), (0x6D,0x301,0x1E3F), (0x6D,0x307,0x1E41),
        (0x6D,0x323,0x1E43), (0x6E,0x300,0x1F9), (0x6E,0x301,0x144), (0x6E,0x303,0xF1),
        (0x6E,0x307,0x1E45), (0x6E,0x30C,0x148), (0x6E,0x323,0x1E47), (0x6E,0x327,0x146),
        (0x6E,0x32D,0x1E4B), (0x6E,0x331,0x1E49), (0x6F,0x300,0xF2), (0x6F,0x301,0xF3),
        (0x6F,0x302,0xF4), (0x6F,0x303,0xF5), (0x6F,0x304,0x14D), (0x6F,0x306,0x14F),
        (0x6F,0x307,0x22F), (0x6F,0x308,0xF6), (0x6F,0x309,0x1ECF), (0x6F,0x30B,0x151),
        (0x6F,0x30C,0x1D2), (0x6F,0x30F,0x20D), (0x6F,0x311,0x20F), (0x6F,0x31B,0x1A1),
        (0x6F,0x323,0x1ECD), (0x6F,0x328,0x1EB), (0x70,0x301,0x1E55), (0x70,0x307,0x1E57),
        (0x72,0x301,0x155), (0x72,0x307,0x1E59), (0x72,0x30C,0x159), (0x72,0x30F,0x211),
        (0x72,0x311,0x213), (0x72,0x323,0x1E5B), (0x72,0x327,0x157), (0x72,0x331,0x1E5F),
        (0x73,0x301,0x15B), (0x73,0x302,0x15D), (0x73,0x307,0x1E61), (0x73,0x30C,0x161),
        (0x73,0x323,0x1E63), (0x73,0x326,0x219), (0x73,0x327,0x15F), (0x74,0x307,0x1E6B),
        (0x74,0x308,0x1E97), (0x74,0x30C,0x165), (0x74,0x323,0x1E6D), (0x74,0x326,0x21B),
        (0x74,0x327,0x163), (0x74,0x32D,0x1E71), (0x74,0x331,0x1E6F), (0x75,0x300,0xF9),
        (0x75,0x301,0xFA), (0x75,0x302,0xFB), (0x75,0x303,0x169), (0x75,0x304,0x16B),
        (0x75,0x306,0x16D), (0x75,0x308,0xFC), (0x75,0x309,0x1EE7), (0x75,0x30A,0x16F),
        (0x75,0x30B,0x171), (0x75,0x30C,0x1D4), (0x75,0x30F,0x215), (0x75,0x311,0x217),
        (0x75,0x31B,0x1B0), (0x75,0x323,0x1EE5), (0x75,0x324,0x1E73), (0x75,0x328,0x173),
        (0x75,0x32D,0x1E77), (0x75,0x330,0x1E75), (0x76,0x303,0x1E7D), (0x76,0x323,0x1E7F),
        (0x77,0x300,0x1E81), (0x77,0x301,0x1E83), (0x77,0x302,0x175), (0x77,0x307,0x1E87),
        (0x77,0x308,0x1E85), (0x77,0x30A,0x1E98), (0x77,0x323,0x1E89), (0x78,0x307,0x1E8B),
        (0x78,0x308,0x1E8D), (0x79,0x300,0x1EF3), (0x79,0x301,0xFD), (0x79,0x302,0x177),
        (0x79,0x303,0x1EF9), (0x79,0x304,0x233), (0x79,0x307,0x1E8F), (0x79,0x308,0xFF),
        (0x79,0x309,0x1EF7), (0x79,0x30A,0x1E99), (0x79,0x323,0x1EF5), (0x7A,0x301,0x17A),
        (0x7A,0x302,0x1E91), (0x7A,0x307,0x17C), (0x7A,0x30C,0x17E), (0x7A,0x323,0x1E93),
        (0x7A,0x331,0x1E95), (0xA8,0x300,0x1FED), (0xA8,0x301,0x385), (0xA8,0x342,0x1FC1),
        (0xC2,0x300,0x1EA6), (0xC2,0x301,0x1EA4), (0xC2,0x303,0x1EAA), (0xC2,0x309,0x1EA8),
        (0xC4,0x304,0x1DE), (0xC5,0x301,0x1FA), (0xC6,0x301,0x1FC), (0xC6,0x304,0x1E2),
        (0xC7,0x301,0x1E08), (0xCA,0x300,0x1EC0), (0xCA,0x301,0x1EBE), (0xCA,0x303,0x1EC4),
        (0xCA,0x309,0x1EC2), (0xCF,0x301,0x1E2E), (0xD4,0x300,0x1ED2), (0xD4,0x301,0x1ED0),
        (0xD4,0x303,0x1ED6), (0xD4,0x309,0x1ED4), (0xD5,0x301,0x1E4C), (0xD5,0x304,0x22C),
        (0xD5,0x308,0x1E4E), (0xD6,0x304,0x22A), (0xD8,0x301,0x1FE), (0xDC,0x300,0x1DB),
        (0xDC,0x301,0x1D7), (0xDC,0x304,0x1D5), (0xDC,0x30C,0x1D9), (0xE2,0x300,0x1EA7),
        (0xE2,0x301,0x1EA5), (0xE2,0x303,0x1EAB), (0xE2,0x309,0x1EA9), (0xE4,0x304,0x1DF),
        (0xE5,0x301,0x1FB), (0xE6,0x301,0x1FD), (0xE6,0x304,0x1E3), (0xE7,0x301,0x1E09),
        (0xEA,0x300,0x1EC1), (0xEA,0x301,0x1EBF), (0xEA,0x303,0x1EC5), (0xEA,0x309,0x1EC3),
        (0xEF,0x301,0x1E2F), (0xF4,0x300,0x1ED3), (0xF4,0x301,0x1ED1), (0xF4,0x303,0x1ED7),
        (0xF4,0x309,0x1ED5), (0xF5,0x301,0x1E4D), (0xF5,0x304,0x22D), (0xF5,0x308,0x1E4F),
        (0xF6,0x304,0x22B), (0xF8,0x301,0x1FF), (0xFC,0x300,0x1DC), (0xFC,0x301,0x1D8),
        (0xFC,0x304,0x1D6), (0xFC,0x30C,0x1DA), (0x102,0x300,0x1EB0), (0x102,0x301,0x1EAE),
        (0x102,0x303,0x1EB4), (0x102,0x309,0x1EB2), (0x103,0x300,0x1EB1), (0x103,0x301,0x1EAF),
        (0x103,0x303,0x1EB5), (0x103,0x309,0x1EB3), (0x112,0x300,0x1E14), (0x112,0x301,0x1E16),
        (0x113,0x300,0x1E15), (0x113,0x301,0x1E17), (0x14C,0x300,0x1E50), (0x14C,0x301,0x1E52),
        (0x14D,0x300,0x1E51), (0x14D,0x301,0x1E53), (0x15A,0x307,0x1E64), (0x15B,0x307,0x1E65),
        (0x160,0x307,0x1E66), (0x161,0x307,0x1E67), (0x168,0x301,0x1E78), (0x169,0x301,0x1E79),
        (0x16A,0x308,0x1E7A), (0x16B,0x308,0x1E7B), (0x17F,0x307,0x1E9B), (0x1A0,0x300,0x1EDC),
        (0x1A0,0x301,0x1EDA), (0x1A0,0x303,0x1EE0), (0x1A0,0x309,0x1EDE), (0x1A0,0x323,0x1EE2),
        (0x1A1,0x300,0x1EDD), (0x1A1,0x301,0x1EDB), (0x1A1,0x303,0x1EE1), (0x1A1,0x309,0x1EDF),
        (0x1A1,0x323,0x1EE3), (0x1AF,0x300,0x1EEA), (0x1AF,0x301,0x1EE8), (0x1AF,0x303,0x1EEE),
        (0x1AF,0x309,0x1EEC), (0x1AF,0x323,0x1EF0), (0x1B0,0x300,0x1EEB), (0x1B0,0x301,0x1EE9),
        (0x1B0,0x303,0x1EEF), (0x1B0,0x309,0x1EED), (0x1B0,0x323,0x1EF1), (0x1B7,0x30C,0x1EE),
        (0x1EA,0x304,0x1EC), (0x1EB,0x304,0x1ED), (0x226,0x304,0x1E0), (0x227,0x304,0x1E1),
        (0x228,0x306,0x1E1C), (0x229,0x306,0x1E1D), (0x22E,0x304,0x230), (0x22F,0x304,0x231),
        (0x292,0x30C,0x1EF), (0x391,0x300,0x1FBA), (0x391,0x301,0x386), (0x391,0x304,0x1FB9),
        (0x391,0x306,0x1FB8), (0x391,0x313,0x1F08), (0x391,0x314,0x1F09), (0x391,0x345,0x1FBC),
        (0x395,0x300,0x1FC8), (0x395,0x301,0x388), (0x395,0x313,0x1F18), (0x395,0x314,0x1F19),
        (0x397,0x300,0x1FCA), (0x397,0x301,0x389), (0x397,0x313,0x1F28), (0x397,0x314,0x1F29),
        (0x397,0x345,0x1FCC), (0x399,0x300,0x1FDA), (0x399,0x301,0x38A), (0x399,0x304,0x1FD9),
        (0x399,0x306,0x1FD8), (0x399,0x308,0x3AA), (0x399,0x313,0x1F38), (0x399,0x314,0x1F39),
        (0x39F,0x300,0x1FF8), (0x39F,0x301,0x38C), (0x39F,0x313,0x1F48), (0x39F,0x314,0x1F49),
        (0x3A1,0x314,0x1FEC), (0x3A5,0x300,0x1FEA), (0x3A5,0x301,0x38E), (0x3A5,0x304,0x1FE9),
        (0x3A5,0x306,0x1FE8), (0x3A5,0x308,0x3AB), (0x3A5,0x314,0x1F59), (0x3A9,0x300,0x1FFA),
        (0x3A9,0x301,0x38F), (0x3A9,0x313,0x1F68), (0x3A9,0x314,0x1F69), (0x3A9,0x345,0x1FFC),
        (0x3AC,0x345,0x1FB4), (0x3AE,0x345,0x1FC4), (0x3B1,0x300,0x1F70), (0x3B1,0x301,0x3AC),
        (0x3B1,0x304,0x1FB1), (0x3B1,0x306,0x1FB0), (0x3B1,0x313,0x1F00), (0x3B1,0x314,0x1F01),
        (0x3B1,0x342,0x1FB6), (0x3B1,0x345,0x1FB3), (0x3B5,0x300,0x1F72), (0x3B5,0x301,0x3AD),
        (0x3B5,0x313,0x1F10), (0x3B5,0x314,0x1F11), (0x3B7,0x300,0x1F74), (0x3B7,0x301,0x3AE),
        (0x3B7,0x313,0x1F20), (0x3B7,0x314,0x1F21), (0x3B7,0x342,0x1FC6), (0x3B7,0x345,0x1FC3),
        (0x3B9,0x300,0x1F76), (0x3B9,0x301,0x3AF), (0x3B9,0x304,0x1FD1), (0x3B9,0x306,0x1FD0),
        (0x3B9,0x308,0x3CA), (0x3B9,0x313,0x1F30), (0x3B9,0x314,0x1F31), (0x3B9,0x342,0x1FD6),
        (0x3BF,0x300,0x1F78), (0x3BF,0x301,0x3CC), (0x3BF,0x313,0x1F40), (0x3BF,0x314,0x1F41),
        (0x3C1,0x313,0x1FE4), (0x3C1,0x314,0x1FE5), (0x3C5,0x300,0x1F7A), (0x3C5,0x301,0x3CD),
        (0x3C5,0x304,0x1FE1), (0x3C5,0x306,0x1FE0), (0x3C5,0x308,0x3CB), (0x3C5,0x313,0x1F50),
        (0x3C5,0x314,0x1F51), (0x3C5,0x342,0x1FE6), (0x3C9,0x300,0x1F7C), (0x3C9,0x301,0x3CE),
        (0x3C9,0x313,0x1F60), (0x3C9,0x314,0x1F61), (0x3C9,0x342,0x1FF6), (0x3C9,0x345,0x1FF3),
        (0x3CA,0x300,0x1FD2), (0x3CA,0x301,0x390), (0x3CA,0x342,0x1FD7), (0x3CB,0x300,0x1FE2),
        (0x3CB,0x301,0x3B0), (0x3CB,0x342,0x1FE7), (0x3CE,0x345,0x1FF4), (0x3D2,0x301,0x3D3),
        (0x3D2,0x308,0x3D4), (0x406,0x308,0x407), (0x410,0x306,0x4D0), (0x410,0x308,0x4D2),
        (0x413,0x301,0x403), (0x415,0x300,0x400), (0x415,0x306,0x4D6), (0x415,0x308,0x401),
        (0x416,0x306,0x4C1), (0x416,0x308,0x4DC), (0x417,0x308,0x4DE), (0x418,0x300,0x40D),
        (0x418,0x304,0x4E2), (0x418,0x306,0x419), (0x418,0x308,0x4E4), (0x41A,0x301,0x40C),
        (0x41E,0x308,0x4E6), (0x423,0x304,0x4EE), (0x423,0x306,0x40E), (0x423,0x308,0x4F0),
        (0x423,0x30B,0x4F2), (0x427,0x308,0x4F4), (0x42B,0x308,0x4F8), (0x42D,0x308,0x4EC),
        (0x430,0x306,0x4D1), (0x430,0x308,0x4D3), (0x433,0x301,0x453), (0x435,0x300,0x450),
        (0x435,0x306,0x4D7), (0x435,0x308,0x451), (0x436,0x306,0x4C2), (0x436,0x308,0x4DD),
        (0x437,0x308,0x4DF), (0x438,0x300,0x45D), (0x438,0x304,0x4E3), (0x438,0x306,0x439),
        (0x438,0x308,0x4E5), (0x43A,0x301,0x45C), (0x43E,0x308,0x4E7), (0x443,0x304,0x4EF),
        (0x443,0x306,0x45E), (0x443,0x308,0x4F1), (0x443,0x30B,0x4F3), (0x447,0x308,0x4F5),
        (0x44B,0x308,0x4F9), (0x44D,0x308,0x4ED), (0x456,0x308,0x457), (0x474,0x30F,0x476),
        (0x475,0x30F,0x477), (0x4D8,0x308,0x4DA), (0x4D9,0x308,0x4DB), (0x4E8,0x308,0x4EA),
        (0x4E9,0x308,0x4EB), (0x627,0x653,0x622), (0x627,0x654,0x623), (0x627,0x655,0x625),
        (0x648,0x654,0x624), (0x64A,0x654,0x626), (0x6C1,0x654,0x6C2), (0x6D2,0x654,0x6D3),
        (0x6D5,0x654,0x6C0), (0x928,0x93C,0x929), (0x930,0x93C,0x931), (0x933,0x93C,0x934),
        (0x9C7,0x9BE,0x9CB), (0x9C7,0x9D7,0x9CC), (0xB47,0xB3E,0xB4B), (0xB47,0xB56,0xB48),
        (0xB47,0xB57,0xB4C), (0xB92,0xBD7,0xB94), (0xBC6,0xBBE,0xBCA), (0xBC6,0xBD7,0xBCC),
        (0xBC7,0xBBE,0xBCB), (0xC46,0xC56,0xC48), (0xCBF,0xCD5,0xCC0), (0xCC6,0xCC2,0xCCA),
        (0xCC6,0xCD5,0xCC7), (0xCC6,0xCD6,0xCC8), (0xCCA,0xCD5,0xCCB), (0xD46,0xD3E,0xD4A),
        (0xD46,0xD57,0xD4C), (0xD47,0xD3E,0xD4B), (0xDD9,0xDCA,0xDDA), (0xDD9,0xDCF,0xDDC),
        (0xDD9,0xDDF,0xDDE), (0xDDC,0xDCA,0xDDD), (0x1025,0x102E,0x1026), (0x1B05,0x1B35,0x1B06),
        (0x1B07,0x1B35,0x1B08), (0x1B09,0x1B35,0x1B0A), (0x1B0B,0x1B35,0x1B0C),
        (0x1B0D,0x1B35,0x1B0E), (0x1B11,0x1B35,0x1B12), (0x1B3A,0x1B35,0x1B3B),
        (0x1B3C,0x1B35,0x1B3D), (0x1B3E,0x1B35,0x1B40), (0x1B3F,0x1B35,0x1B41),
        (0x1B42,0x1B35,0x1B43), (0x1E36,0x304,0x1E38), (0x1E37,0x304,0x1E39), (0x1E5A,0x304,0x1E5C),
        (0x1E5B,0x304,0x1E5D), (0x1E62,0x307,0x1E68), (0x1E63,0x307,0x1E69), (0x1EA0,0x302,0x1EAC),
        (0x1EA0,0x306,0x1EB6), (0x1EA1,0x302,0x1EAD), (0x1EA1,0x306,0x1EB7), (0x1EB8,0x302,0x1EC6),
        (0x1EB9,0x302,0x1EC7), (0x1ECC,0x302,0x1ED8), (0x1ECD,0x302,0x1ED9), (0x1F00,0x300,0x1F02),
        (0x1F00,0x301,0x1F04), (0x1F00,0x342,0x1F06), (0x1F00,0x345,0x1F80), (0x1F01,0x300,0x1F03),
        (0x1F01,0x301,0x1F05), (0x1F01,0x342,0x1F07), (0x1F01,0x345,0x1F81), (0x1F02,0x345,0x1F82),
        (0x1F03,0x345,0x1F83), (0x1F04,0x345,0x1F84), (0x1F05,0x345,0x1F85), (0x1F06,0x345,0x1F86),
        (0x1F07,0x345,0x1F87), (0x1F08,0x300,0x1F0A), (0x1F08,0x301,0x1F0C), (0x1F08,0x342,0x1F0E),
        (0x1F08,0x345,0x1F88), (0x1F09,0x300,0x1F0B), (0x1F09,0x301,0x1F0D), (0x1F09,0x342,0x1F0F),
        (0x1F09,0x345,0x1F89), (0x1F0A,0x345,0x1F8A), (0x1F0B,0x345,0x1F8B), (0x1F0C,0x345,0x1F8C),
        (0x1F0D,0x345,0x1F8D), (0x1F0E,0x345,0x1F8E), (0x1F0F,0x345,0x1F8F), (0x1F10,0x300,0x1F12),
        (0x1F10,0x301,0x1F14), (0x1F11,0x300,0x1F13), (0x1F11,0x301,0x1F15), (0x1F18,0x300,0x1F1A),
        (0x1F18,0x301,0x1F1C), (0x1F19,0x300,0x1F1B), (0x1F19,0x301,0x1F1D), (0x1F20,0x300,0x1F22),
        (0x1F20,0x301,0x1F24), (0x1F20,0x342,0x1F26), (0x1F20,0x345,0x1F90), (0x1F21,0x300,0x1F23),
        (0x1F21,0x301,0x1F25), (0x1F21,0x342,0x1F27), (0x1F21,0x345,0x1F91), (0x1F22,0x345,0x1F92),
        (0x1F23,0x345,0x1F93), (0x1F24,0x345,0x1F94), (0x1F25,0x345,0x1F95), (0x1F26,0x345,0x1F96),
        (0x1F27,0x345,0x1F97), (0x1F28,0x300,0x1F2A), (0x1F28,0x301,0x1F2C), (0x1F28,0x342,0x1F2E),
        (0x1F28,0x345,0x1F98), (0x1F29,0x300,0x1F2B), (0x1F29,0x301,0x1F2D), (0x1F29,0x342,0x1F2F),
        (0x1F29,0x345,0x1F99), (0x1F2A,0x345,0x1F9A), (0x1F2B,0x345,0x1F9B), (0x1F2C,0x345,0x1F9C),
        (0x1F2D,0x345,0x1F9D), (0x1F2E,0x345,0x1F9E), (0x1F2F,0x345,0x1F9F), (0x1F30,0x300,0x1F32),
        (0x1F30,0x301,0x1F34), (0x1F30,0x342,0x1F36), (0x1F31,0x300,0x1F33), (0x1F31,0x301,0x1F35),
        (0x1F31,0x342,0x1F37), (0x1F38,0x300,0x1F3A), (0x1F38,0x301,0x1F3C), (0x1F38,0x342,0x1F3E),
        (0x1F39,0x300,0x1F3B), (0x1F39,0x301,0x1F3D), (0x1F39,0x342,0x1F3F), (0x1F40,0x300,0x1F42),
        (0x1F40,0x301,0x1F44), (0x1F41,0x300,0x1F43), (0x1F41,0x301,0x1F45), (0x1F48,0x300,0x1F4A),
        (0x1F48,0x301,0x1F4C), (0x1F49,0x300,0x1F4B), (0x1F49,0x301,0x1F4D), (0x1F50,0x300,0x1F52),
        (0x1F50,0x301,0x1F54), (0x1F50,0x342,0x1F56), (0x1F51,0x300,0x1F53), (0x1F51,0x301,0x1F55),
        (0x1F51,0x342,0x1F57), (0x1F59,0x300,0x1F5B), (0x1F59,0x301,0x1F5D), (0x1F59,0x342,0x1F5F),
        (0x1F60,0x300,0x1F62), (0x1F60,0x301,0x1F64), (0x1F60,0x342,0x1F66), (0x1F60,0x345,0x1FA0),
        (0x1F61,0x300,0x1F63), (0x1F61,0x301,0x1F65), (0x1F61,0x342,0x1F67), (0x1F61,0x345,0x1FA1),
        (0x1F62,0x345,0x1FA2), (0x1F63,0x345,0x1FA3), (0x1F64,0x345,0x1FA4), (0x1F65,0x345,0x1FA5),
        (0x1F66,0x345,0x1FA6), (0x1F67,0x345,0x1FA7), (0x1F68,0x300,0x1F6A), (0x1F68,0x301,0x1F6C),
        (0x1F68,0x342,0x1F6E), (0x1F68,0x345,0x1FA8), (0x1F69,0x300,0x1F6B), (0x1F69,0x301,0x1F6D),
        (0x1F69,0x342,0x1F6F), (0x1F69,0x345,0x1FA9), (0x1F6A,0x345,0x1FAA), (0x1F6B,0x345,0x1FAB),
        (0x1F6C,0x345,0x1FAC), (0x1F6D,0x345,0x1FAD), (0x1F6E,0x345,0x1FAE), (0x1F6F,0x345,0x1FAF),
        (0x1F70,0x345,0x1FB2), (0x1F74,0x345,0x1FC2), (0x1F7C,0x345,0x1FF2), (0x1FB6,0x345,0x1FB7),
        (0x1FBF,0x300,0x1FCD), (0x1FBF,0x301,0x1FCE), (0x1FBF,0x342,0x1FCF), (0x1FC6,0x345,0x1FC7),
        (0x1FF6,0x345,0x1FF7), (0x1FFE,0x300,0x1FDD), (0x1FFE,0x301,0x1FDE), (0x1FFE,0x342,0x1FDF),
        (0x2190,0x338,0x219A), (0x2192,0x338,0x219B), (0x2194,0x338,0x21AE), (0x21D0,0x338,0x21CD),
        (0x21D2,0x338,0x21CF), (0x21D4,0x338,0x21CE), (0x2203,0x338,0x2204), (0x2208,0x338,0x2209),
        (0x220B,0x338,0x220C), (0x2223,0x338,0x2224), (0x2225,0x338,0x2226), (0x223C,0x338,0x2241),
        (0x2243,0x338,0x2244), (0x2245,0x338,0x2247), (0x2248,0x338,0x2249), (0x224D,0x338,0x226D),
        (0x2261,0x338,0x2262), (0x2264,0x338,0x2270), (0x2265,0x338,0x2271), (0x2272,0x338,0x2274),
        (0x2273,0x338,0x2275), (0x2276,0x338,0x2278), (0x2277,0x338,0x2279), (0x227A,0x338,0x2280),
        (0x227B,0x338,0x2281), (0x227C,0x338,0x22E0), (0x227D,0x338,0x22E1), (0x2282,0x338,0x2284),
        (0x2283,0x338,0x2285), (0x2286,0x338,0x2288), (0x2287,0x338,0x2289), (0x2291,0x338,0x22E2),
        (0x2292,0x338,0x22E3), (0x22A2,0x338,0x22AC), (0x22A8,0x338,0x22AD), (0x22A9,0x338,0x22AE),
        (0x22AB,0x338,0x22AF), (0x22B2,0x338,0x22EA), (0x22B3,0x338,0x22EB), (0x22B4,0x338,0x22EC),
        (0x22B5,0x338,0x22ED), (0x3046,0x3099,0x3094), (0x304B,0x3099,0x304C),
        (0x304D,0x3099,0x304E), (0x304F,0x3099,0x3050), (0x3051,0x3099,0x3052),
        (0x3053,0x3099,0x3054), (0x3055,0x3099,0x3056), (0x3057,0x3099,0x3058),
        (0x3059,0x3099,0x305A), (0x305B,0x3099,0x305C), (0x305D,0x3099,0x305E),
        (0x305F,0x3099,0x3060), (0x3061,0x3099,0x3062), (0x3064,0x3099,0x3065),
        (0x3066,0x3099,0x3067), (0x3068,0x3099,0x3069), (0x306F,0x3099,0x3070),
        (0x306F,0x309A,0x3071), (0x3072,0x3099,0x3073), (0x3072,0x309A,0x3074),
        (0x3075,0x3099,0x3076), (0x3075,0x309A,0x3077), (0x3078,0x3099,0x3079),
        (0x3078,0x309A,0x307A), (0x307B,0x3099,0x307C), (0x307B,0x309A,0x307D),
        (0x309D,0x3099,0x309E), (0x30A6,0x3099,0x30F4), (0x30AB,0x3099,0x30AC),
        (0x30AD,0x3099,0x30AE), (0x30AF,0x3099,0x30B0), (0x30B1,0x3099,0x30B2),
        (0x30B3,0x3099,0x30B4), (0x30B5,0x3099,0x30B6), (0x30B7,0x3099,0x30B8),
        (0x30B9,0x3099,0x30BA), (0x30BB,0x3099,0x30BC), (0x30BD,0x3099,0x30BE),
        (0x30BF,0x3099,0x30C0), (0x30C1,0x3099,0x30C2), (0x30C4,0x3099,0x30C5),
        (0x30C6,0x3099,0x30C7), (0x30C8,0x3099,0x30C9), (0x30CF,0x3099,0x30D0),
        (0x30CF,0x309A,0x30D1), (0x30D2,0x3099,0x30D3), (0x30D2,0x309A,0x30D4),
        (0x30D5,0x3099,0x30D6), (0x30D5,0x309A,0x30D7), (0x30D8,0x3099,0x30D9),
        (0x30D8,0x309A,0x30DA), (0x30DB,0x3099,0x30DC), (0x30DB,0x309A,0x30DD),
        (0x30EF,0x3099,0x30F7), (0x30F0,0x3099,0x30F8), (0x30F1,0x3099,0x30F9),
        (0x30F2,0x3099,0x30FA), (0x30FD,0x3099,0x30FE), (0x105D2,0x307,0x105C9),
        (0x105DA,0x307,0x105E4), (0x11099,0x110BA,0x1109A), (0x1109B,0x110BA,0x1109C),
        (0x110A5,0x110BA,0x110AB), (0x11131,0x11127,0x1112E), (0x11132,0x11127,0x1112F),
        (0x11347,0x1133E,0x1134B), (0x11347,0x11357,0x1134C), (0x11382,0x113C9,0x11383),
        (0x11384,0x113BB,0x11385), (0x1138B,0x113C2,0x1138E), (0x11390,0x113C9,0x11391),
        (0x113C2,0x113B8,0x113C7), (0x113C2,0x113C2,0x113C5), (0x113C2,0x113C9,0x113C8),
        (0x114B9,0x114B0,0x114BC), (0x114B9,0x114BA,0x114BB), (0x114B9,0x114BD,0x114BE),
        (0x115B8,0x115AF,0x115BA), (0x115B9,0x115AF,0x115BB), (0x11935,0x11930,0x11938),
        (0x1611E,0x1611E,0x16121), (0x1611E,0x1611F,0x16123), (0x1611E,0x16120,0x16125),
        (0x1611E,0x16129,0x16122), (0x16121,0x1611F,0x16126), (0x16121,0x16120,0x16128),
        (0x16122,0x1611F,0x16127), (0x16129,0x1611F,0x16124), (0x16D63,0x16D67,0x16D69),
        (0x16D67,0x16D67,0x16D68), (0x16D69,0x16D67,0x16D6A),
    ];
    /// Code points that NFC replaces even in isolation (singletons, composition exclusions), sorted.
    pub(super) const SINGLES: &[(u32, &[u32])] = &[
        (0x340,&[0x300]), (0x341,&[0x301]), (0x343,&[0x313]), (0x344,&[0x308,0x301]),
        (0x374,&[0x2B9]), (0x37E,&[0x3B]), (0x387,&[0xB7]), (0x958,&[0x915,0x93C]),
        (0x959,&[0x916,0x93C]), (0x95A,&[0x917,0x93C]), (0x95B,&[0x91C,0x93C]),
        (0x95C,&[0x921,0x93C]), (0x95D,&[0x922,0x93C]), (0x95E,&[0x92B,0x93C]),
        (0x95F,&[0x92F,0x93C]), (0x9DC,&[0x9A1,0x9BC]), (0x9DD,&[0x9A2,0x9BC]),
        (0x9DF,&[0x9AF,0x9BC]), (0xA33,&[0xA32,0xA3C]), (0xA36,&[0xA38,0xA3C]),
        (0xA59,&[0xA16,0xA3C]), (0xA5A,&[0xA17,0xA3C]), (0xA5B,&[0xA1C,0xA3C]),
        (0xA5E,&[0xA2B,0xA3C]), (0xB5C,&[0xB21,0xB3C]), (0xB5D,&[0xB22,0xB3C]),
        (0xF43,&[0xF42,0xFB7]), (0xF4D,&[0xF4C,0xFB7]), (0xF52,&[0xF51,0xFB7]),
        (0xF57,&[0xF56,0xFB7]), (0xF5C,&[0xF5B,0xFB7]), (0xF69,&[0xF40,0xFB5]),
        (0xF73,&[0xF71,0xF72]), (0xF75,&[0xF71,0xF74]), (0xF76,&[0xFB2,0xF80]),
        (0xF78,&[0xFB3,0xF80]), (0xF81,&[0xF71,0xF80]), (0xF93,&[0xF92,0xFB7]),
        (0xF9D,&[0xF9C,0xFB7]), (0xFA2,&[0xFA1,0xFB7]), (0xFA7,&[0xFA6,0xFB7]),
        (0xFAC,&[0xFAB,0xFB7]), (0xFB9,&[0xF90,0xFB5]), (0x1F71,&[0x3AC]), (0x1F73,&[0x3AD]),
        (0x1F75,&[0x3AE]), (0x1F77,&[0x3AF]), (0x1F79,&[0x3CC]), (0x1F7B,&[0x3CD]),
        (0x1F7D,&[0x3CE]), (0x1FBB,&[0x386]), (0x1FBE,&[0x3B9]), (0x1FC9,&[0x388]),
        (0x1FCB,&[0x389]), (0x1FD3,&[0x390]), (0x1FDB,&[0x38A]), (0x1FE3,&[0x3B0]),
        (0x1FEB,&[0x38E]), (0x1FEE,&[0x385]), (0x1FEF,&[0x60]), (0x1FF9,&[0x38C]),
        (0x1FFB,&[0x38F]), (0x1FFD,&[0xB4]), (0x2000,&[0x2002]), (0x2001,&[0x2003]),
        (0x2126,&[0x3A9]), (0x212A,&[0x4B]), (0x212B,&[0xC5]), (0x2329,&[0x3008]),
        (0x232A,&[0x3009]), (0x2ADC,&[0x2ADD,0x338]), (0xF900,&[0x8C48]), (0xF901,&[0x66F4]),
        (0xF902,&[0x8ECA]), (0xF903,&[0x8CC8]), (0xF904,&[0x6ED1]), (0xF905,&[0x4E32]),
        (0xF906,&[0x53E5]), (0xF907,&[0x9F9C]), (0xF908,&[0x9F9C]), (0xF909,&[0x5951]),
        (0xF90A,&[0x91D1]), (0xF90B,&[0x5587]), (0xF90C,&[0x5948]), (0xF90D,&[0x61F6]),
        (0xF90E,&[0x7669]), (0xF90F,&[0x7F85]), (0xF910,&[0x863F]), (0xF911,&[0x87BA]),
        (0xF912,&[0x88F8]), (0xF913,&[0x908F]), (0xF914,&[0x6A02]), (0xF915,&[0x6D1B]),
        (0xF916,&[0x70D9]), (0xF917,&[0x73DE]), (0xF918,&[0x843D]), (0xF919,&[0x916A]),
        (0xF91A,&[0x99F1]), (0xF91B,&[0x4E82]), (0xF91C,&[0x5375]), (0xF91D,&[0x6B04]),
        (0xF91E,&[0x721B]), (0xF91F,&[0x862D]), (0xF920,&[0x9E1E]), (0xF921,&[0x5D50]),
        (0xF922,&[0x6FEB]), (0xF923,&[0x85CD]), (0xF924,&[0x8964]), (0xF925,&[0x62C9]),
        (0xF926,&[0x81D8]), (0xF927,&[0x881F]), (0xF928,&[0x5ECA]), (0xF929,&[0x6717]),
        (0xF92A,&[0x6D6A]), (0xF92B,&[0x72FC]), (0xF92C,&[0x90CE]), (0xF92D,&[0x4F86]),
        (0xF92E,&[0x51B7]), (0xF92F,&[0x52DE]), (0xF930,&[0x64C4]), (0xF931,&[0x6AD3]),
        (0xF932,&[0x7210]), (0xF933,&[0x76E7]), (0xF934,&[0x8001]), (0xF935,&[0x8606]),
        (0xF936,&[0x865C]), (0xF937,&[0x8DEF]), (0xF938,&[0x9732]), (0xF939,&[0x9B6F]),
        (0xF93A,&[0x9DFA]), (0xF93B,&[0x788C]), (0xF93C,&[0x797F]), (0xF93D,&[0x7DA0]),
        (0xF93E,&[0x83C9]), (0xF93F,&[0x9304]), (0xF940,&[0x9E7F]), (0xF941,&[0x8AD6]),
        (0xF942,&[0x58DF]), (0xF943,&[0x5F04]), (0xF944,&[0x7C60]), (0xF945,&[0x807E]),
        (0xF946,&[0x7262]), (0xF947,&[0x78CA]), (0xF948,&[0x8CC2]), (0xF949,&[0x96F7]),
        (0xF94A,&[0x58D8]), (0xF94B,&[0x5C62]), (0xF94C,&[0x6A13]), (0xF94D,&[0x6DDA]),
        (0xF94E,&[0x6F0F]), (0xF94F,&[0x7D2F]), (0xF950,&[0x7E37]), (0xF951,&[0x964B]),
        (0xF952,&[0x52D2]), (0xF953,&[0x808B]), (0xF954,&[0x51DC]), (0xF955,&[0x51CC]),
        (0xF956,&[0x7A1C]), (0xF957,&[0x7DBE]), (0xF958,&[0x83F1]), (0xF959,&[0x9675]),
        (0xF95A,&[0x8B80]), (0xF95B,&[0x62CF]), (0xF95C,&[0x6A02]), (0xF95D,&[0x8AFE]),
        (0xF95E,&[0x4E39]), (0xF95F,&[0x5BE7]), (0xF960,&[0x6012]), (0xF961,&[0x7387]),
        (0xF962,&[0x7570]), (0xF963,&[0x5317]), (0xF964,&[0x78FB]), (0xF965,&[0x4FBF]),
        (0xF966,&[0x5FA9]), (0xF967,&[0x4E0D]), (0xF968,&[0x6CCC]), (0xF969,&[0x6578]),
        (0xF96A,&[0x7D22]), (0xF96B,&[0x53C3]), (0xF96C,&[0x585E]), (0xF96D,&[0x7701]),
        (0xF96E,&[0x8449]), (0xF96F,&[0x8AAA]), (0xF970,&[0x6BBA]), (0xF971,&[0x8FB0]),
        (0xF972,&[0x6C88]), (0xF973,&[0x62FE]), (0xF974,&[0x82E5]), (0xF975,&[0x63A0]),
        (0xF976,&[0x7565]), (0xF977,&[0x4EAE]), (0xF978,&[0x5169]), (0xF979,&[0x51C9]),
        (0xF97A,&[0x6881]), (0xF97B,&[0x7CE7]), (0xF97C,&[0x826F]), (0xF97D,&[0x8AD2]),
        (0xF97E,&[0x91CF]), (0xF97F,&[0x52F5]), (0xF980,&[0x5442]), (0xF981,&[0x5973]),
        (0xF982,&[0x5EEC]), (0xF983,&[0x65C5]), (0xF984,&[0x6FFE]), (0xF985,&[0x792A]),
        (0xF986,&[0x95AD]), (0xF987,&[0x9A6A]), (0xF988,&[0x9E97]), (0xF989,&[0x9ECE]),
        (0xF98A,&[0x529B]), (0xF98B,&[0x66C6]), (0xF98C,&[0x6B77]), (0xF98D,&[0x8F62]),
        (0xF98E,&[0x5E74]), (0xF98F,&[0x6190]), (0xF990,&[0x6200]), (0xF991,&[0x649A]),
        (0xF992,&[0x6F23]), (0xF993,&[0x7149]), (0xF994,&[0x7489]), (0xF995,&[0x79CA]),
        (0xF996,&[0x7DF4]), (0xF997,&[0x806F]), (0xF998,&[0x8F26]), (0xF999,&[0x84EE]),
        (0xF99A,&[0x9023]), (0xF99B,&[0x934A]), (0xF99C,&[0x5217]), (0xF99D,&[0x52A3]),
        (0xF99E,&[0x54BD]), (0xF99F,&[0x70C8]), (0xF9A0,&[0x88C2]), (0xF9A1,&[0x8AAA]),
        (0xF9A2,&[0x5EC9]), (0xF9A3,&[0x5FF5]), (0xF9A4,&[0x637B]), (0xF9A5,&[0x6BAE]),
        (0xF9A6,&[0x7C3E]), (0xF9A7,&[0x7375]), (0xF9A8,&[0x4EE4]), (0xF9A9,&[0x56F9]),
        (0xF9AA,&[0x5BE7]), (0xF9AB,&[0x5DBA]), (0xF9AC,&[0x601C]), (0xF9AD,&[0x73B2]),
        (0xF9AE,&[0x7469]), (0xF9AF,&[0x7F9A]), (0xF9B0,&[0x8046]), (0xF9B1,&[0x9234]),
        (0xF9B2,&[0x96F6]), (0xF9B3,&[0x9748]), (0xF9B4,&[0x9818]), (0xF9B5,&[0x4F8B]),
        (0xF9B6,&[0x79AE]), (0xF9B7,&[0x91B4]), (0xF9B8,&[0x96B8]), (0xF9B9,&[0x60E1]),
        (0xF9BA,&[0x4E86]), (0xF9BB,&[0x50DA]), (0xF9BC,&[0x5BEE]), (0xF9BD,&[0x5C3F]),
        (0xF9BE,&[0x6599]), (0xF9BF,&[0x6A02]), (0xF9C0,&[0x71CE]), (0xF9C1,&[0x7642]),
        (0xF9C2,&[0x84FC]), (0xF9C3,&[0x907C]), (0xF9C4,&[0x9F8D]), (0xF9C5,&[0x6688]),
        (0xF9C6,&[0x962E]), (0xF9C7,&[0x5289]), (0xF9C8,&[0x677B]), (0xF9C9,&[0x67F3]),
        (0xF9CA,&[0x6D41]), (0xF9CB,&[0x6E9C]), (0xF9CC,&[0x7409]), (0xF9CD,&[0x7559]),
        (0xF9CE,&[0x786B]), (0xF9CF,&[0x7D10]), (0xF9D0,&[0x985E]), (0xF9D1,&[0x516D]),
        (0xF9D2,&[0x622E]), (0xF9D3,&[0x9678]), (0xF9D4,&[0x502B]), (0xF9D5,&[0x5D19]),
        (0xF9D6,&[0x6DEA]), (0xF9D7,&[0x8F2A]), (0xF9D8,&[0x5F8B]), (0xF9D9,&[0x6144]),
        (0xF9DA,&[0x6817]), (0xF9DB,&[0x7387]), (0xF9DC,&[0x9686]), (0xF9DD,&[0x5229]),
        (0xF9DE,&[0x540F]), (0xF9DF,&[0x5C65]), (0xF9E0,&[0x6613]), (0xF9E1,&[0x674E]),
        (0xF9E2,&[0x68A8]), (0xF9E3,&[0x6CE5]), (0xF9E4,&[0x7406]), (0xF9E5,&[0x75E2]),
        (0xF9E6,&[0x7F79]), (0xF9E7,&[0x88CF]), (0xF9E8,&[0x88E1]), (0xF9E9,&[0x91CC]),
        (0xF9EA,&[0x96E2]), (0xF9EB,&[0x533F]), (0xF9EC,&[0x6EBA]), (0xF9ED,&[0x541D]),
        (0xF9EE,&[0x71D0]), (0xF9EF,&[0x7498]), (0xF9F0,&[0x85FA]), (0xF9F1,&[0x96A3]),
        (0xF9F2,&[0x9C57]), (0xF9F3,&[0x9E9F]), (0xF9F4,&[0x6797]), (0xF9F5,&[0x6DCB]),
        (0xF9F6,&[0x81E8]), (0xF9F7,&[0x7ACB]), (0xF9F8,&[0x7B20]), (0xF9F9,&[0x7C92]),
        (0xF9FA,&[0x72C0]), (0xF9FB,&[0x7099]), (0xF9FC,&[0x8B58]), (0xF9FD,&[0x4EC0]),
        (0xF9FE,&[0x8336]), (0xF9FF,&[0x523A]), (0xFA00,&[0x5207]), (0xFA01,&[0x5EA6]),
        (0xFA02,&[0x62D3]), (0xFA03,&[0x7CD6]), (0xFA04,&[0x5B85]), (0xFA05,&[0x6D1E]),
        (0xFA06,&[0x66B4]), (0xFA07,&[0x8F3B]), (0xFA08,&[0x884C]), (0xFA09,&[0x964D]),
        (0xFA0A,&[0x898B]), (0xFA0B,&[0x5ED3]), (0xFA0C,&[0x5140]), (0xFA0D,&[0x55C0]),
        (0xFA10,&[0x585A]), (0xFA12,&[0x6674]), (0xFA15,&[0x51DE]), (0xFA16,&[0x732A]),
        (0xFA17,&[0x76CA]), (0xFA18,&[0x793C]), (0xFA19,&[0x795E]), (0xFA1A,&[0x7965]),
        (0xFA1B,&[0x798F]), (0xFA1C,&[0x9756]), (0xFA1D,&[0x7CBE]), (0xFA1E,&[0x7FBD]),
        (0xFA20,&[0x8612]), (0xFA22,&[0x8AF8]), (0xFA25,&[0x9038]), (0xFA26,&[0x90FD]),
        (0xFA2A,&[0x98EF]), (0xFA2B,&[0x98FC]), (0xFA2C,&[0x9928]), (0xFA2D,&[0x9DB4]),
        (0xFA2E,&[0x90DE]), (0xFA2F,&[0x96B7]), (0xFA30,&[0x4FAE]), (0xFA31,&[0x50E7]),
        (0xFA32,&[0x514D]), (0xFA33,&[0x52C9]), (0xFA34,&[0x52E4]), (0xFA35,&[0x5351]),
        (0xFA36,&[0x559D]), (0xFA37,&[0x5606]), (0xFA38,&[0x5668]), (0xFA39,&[0x5840]),
        (0xFA3A,&[0x58A8]), (0xFA3B,&[0x5C64]), (0xFA3C,&[0x5C6E]), (0xFA3D,&[0x6094]),
        (0xFA3E,&[0x6168]), (0xFA3F,&[0x618E]), (0xFA40,&[0x61F2]), (0xFA41,&[0x654F]),
        (0xFA42,&[0x65E2]), (0xFA43,&[0x6691]), (0xFA44,&[0x6885]), (0xFA45,&[0x6D77]),
        (0xFA46,&[0x6E1A]), (0xFA47,&[0x6F22]), (0xFA48,&[0x716E]), (0xFA49,&[0x722B]),
        (0xFA4A,&[0x7422]), (0xFA4B,&[0x7891]), (0xFA4C,&[0x793E]), (0xFA4D,&[0x7949]),
        (0xFA4E,&[0x7948]), (0xFA4F,&[0x7950]), (0xFA50,&[0x7956]), (0xFA51,&[0x795D]),
        (0xFA52,&[0x798D]), (0xFA53,&[0x798E]), (0xFA54,&[0x7A40]), (0xFA55,&[0x7A81]),
        (0xFA56,&[0x7BC0]), (0xFA57,&[0x7DF4]), (0xFA58,&[0x7E09]), (0xFA59,&[0x7E41]),
        (0xFA5A,&[0x7F72]), (0xFA5B,&[0x8005]), (0xFA5C,&[0x81ED]), (0xFA5D,&[0x8279]),
        (0xFA5E,&[0x8279]), (0xFA5F,&[0x8457]), (0xFA60,&[0x8910]), (0xFA61,&[0x8996]),
        (0xFA62,&[0x8B01]), (0xFA63,&[0x8B39]), (0xFA64,&[0x8CD3]), (0xFA65,&[0x8D08]),
        (0xFA66,&[0x8FB6]), (0xFA67,&[0x9038]), (0xFA68,&[0x96E3]), (0xFA69,&[0x97FF]),
        (0xFA6A,&[0x983B]), (0xFA6B,&[0x6075]), (0xFA6C,&[0x242EE]), (0xFA6D,&[0x8218]),
        (0xFA70,&[0x4E26]), (0xFA71,&[0x51B5]), (0xFA72,&[0x5168]), (0xFA73,&[0x4F80]),
        (0xFA74,&[0x5145]), (0xFA75,&[0x5180]), (0xFA76,&[0x52C7]), (0xFA77,&[0x52FA]),
        (0xFA78,&[0x559D]), (0xFA79,&[0x5555]), (0xFA7A,&[0x5599]), (0xFA7B,&[0x55E2]),
        (0xFA7C,&[0x585A]), (0xFA7D,&[0x58B3]), (0xFA7E,&[0x5944]), (0xFA7F,&[0x5954]),
        (0xFA80,&[0x5A62]), (0xFA81,&[0x5B28]), (0xFA82,&[0x5ED2]), (0xFA83,&[0x5ED9]),
        (0xFA84,&[0x5F69]), (0xFA85,&[0x5FAD]), (0xFA86,&[0x60D8]), (0xFA87,&[0x614E]),
        (0xFA88,&[0x6108]), (0xFA89,&[0x618E]), (0xFA8A,&[0x6160]), (0xFA8B,&[0x61F2]),
        (0xFA8C,&[0x6234]), (0xFA8D,&[0x63C4]), (0xFA8E,&[0x641C]), (0xFA8F,&[0x6452]),
        (0xFA90,&[0x6556]), (0xFA91,&[0x6674]), (0xFA92,&[0x6717]), (0xFA93,&[0x671B]),
        (0xFA94,&[0x6756]), (0xFA95,&[0x6B79]), (0xFA96,&[0x6BBA]), (0xFA97,&[0x6D41]),
        (0xFA98,&[0x6EDB]), (0xFA99,&[0x6ECB]), (0xFA9A,&[0x6F22]), (0xFA9B,&[0x701E]),
        (0xFA9C,&[0x716E]), (0xFA9D,&[0x77A7]), (0xFA9E,&[0x7235]), (0xFA9F,&[0x72AF]),
        (0xFAA0,&[0x732A]), (0xFAA1,&[0x7471]), (0xFAA2,&[0x7506]), (0xFAA3,&[0x753B]),
        (0xFAA4,&[0x761D]), (0xFAA5,&[0x761F]), (0xFAA6,&[0x76CA]), (0xFAA7,&[0x76DB]),
        (0xFAA8,&[0x76F4]), (0xFAA9,&[0x774A]), (0xFAAA,&[0x7740]), (0xFAAB,&[0x78CC]),
        (0xFAAC,&[0x7AB1]), (0xFAAD,&[0x7BC0]), (0xFAAE,&[0x7C7B]), (0xFAAF,&[0x7D5B]),
        (0xFAB0,&[0x7DF4]), (0xFAB1,&[0x7F3E]), (0xFAB2,&[0x8005]), (0xFAB3,&[0x8352]),
        (0xFAB4,&[0x83EF]), (0xFAB5,&[0x8779]), (0xFAB6,&[0x8941]), (0xFAB7,&[0x8986]),
        (0xFAB8,&[0x8996]), (0xFAB9,&[0x8ABF]), (0xFABA,&[0x8AF8]), (0xFABB,&[0x8ACB]),
        (0xFABC,&[0x8B01]), (0xFABD,&[0x8AFE]), (0xFABE,&[0x8AED]), (0xFABF,&[0x8B39]),
        (0xFAC0,&[0x8B8A]), (0xFAC1,&[0x8D08]), (0xFAC2,&[0x8F38]), (0xFAC3,&[0x9072]),
        (0xFAC4,&[0x9199]), (0xFAC5,&[0x9276]), (0xFAC6,&[0x967C]), (0xFAC7,&[0x96E3]),
        (0xFAC8,&[0x9756]), (0xFAC9,&[0x97DB]), (0xFACA,&[0x97FF]), (0xFACB,&[0x980B]),
        (0xFACC,&[0x983B]), (0xFACD,&[0x9B12]), (0xFACE,&[0x9F9C]), (0xFACF,&[0x2284A]),
        (0xFAD0,&[0x22844]), (0xFAD1,&[0x233D5]), (0xFAD2,&[0x3B9D]), (0xFAD3,&[0x4018]),
        (0xFAD4,&[0x4039]), (0xFAD5,&[0x25249]), (0xFAD6,&[0x25CD0]), (0xFAD7,&[0x27ED3]),
        (0xFAD8,&[0x9F43]), (0xFAD9,&[0x9F8E]), (0xFB1D,&[0x5D9,0x5B4]), (0xFB1F,&[0x5F2,0x5B7]),
        (0xFB2A,&[0x5E9,0x5C1]), (0xFB2B,&[0x5E9,0x5C2]), (0xFB2C,&[0x5E9,0x5BC,0x5C1]),
        (0xFB2D,&[0x5E9,0x5BC,0x5C2]), (0xFB2E,&[0x5D0,0x5B7]), (0xFB2F,&[0x5D0,0x5B8]),
        (0xFB30,&[0x5D0,0x5BC]), (0xFB31,&[0x5D1,0x5BC]), (0xFB32,&[0x5D2,0x5BC]),
        (0xFB33,&[0x5D3,0x5BC]), (0xFB34,&[0x5D4,0x5BC]), (0xFB35,&[0x5D5,0x5BC]),
        (0xFB36,&[0x5D6,0x5BC]), (0xFB38,&[0x5D8,0x5BC]), (0xFB39,&[0x5D9,0x5BC]),
        (0xFB3A,&[0x5DA,0x5BC]), (0xFB3B,&[0x5DB,0x5BC]), (0xFB3C,&[0x5DC,0x5BC]),
        (0xFB3E,&[0x5DE,0x5BC]), (0xFB40,&[0x5E0,0x5BC]), (0xFB41,&[0x5E1,0x5BC]),
        (0xFB43,&[0x5E3,0x5BC]), (0xFB44,&[0x5E4,0x5BC]), (0xFB46,&[0x5E6,0x5BC]),
        (0xFB47,&[0x5E7,0x5BC]), (0xFB48,&[0x5E8,0x5BC]), (0xFB49,&[0x5E9,0x5BC]),
        (0xFB4A,&[0x5EA,0x5BC]), (0xFB4B,&[0x5D5,0x5B9]), (0xFB4C,&[0x5D1,0x5BF]),
        (0xFB4D,&[0x5DB,0x5BF]), (0xFB4E,&[0x5E4,0x5BF]), (0x1D15E,&[0x1D157,0x1D165]),
        (0x1D15F,&[0x1D158,0x1D165]), (0x1D160,&[0x1D158,0x1D165,0x1D16E]),
        (0x1D161,&[0x1D158,0x1D165,0x1D16F]), (0x1D162,&[0x1D158,0x1D165,0x1D170]),
        (0x1D163,&[0x1D158,0x1D165,0x1D171]), (0x1D164,&[0x1D158,0x1D165,0x1D172]),
        (0x1D1BB,&[0x1D1B9,0x1D165]), (0x1D1BC,&[0x1D1BA,0x1D165]),
        (0x1D1BD,&[0x1D1B9,0x1D165,0x1D16E]), (0x1D1BE,&[0x1D1BA,0x1D165,0x1D16E]),
        (0x1D1BF,&[0x1D1B9,0x1D165,0x1D16F]), (0x1D1C0,&[0x1D1BA,0x1D165,0x1D16F]),
        (0x2F800,&[0x4E3D]), (0x2F801,&[0x4E38]), (0x2F802,&[0x4E41]), (0x2F803,&[0x20122]),
        (0x2F804,&[0x4F60]), (0x2F805,&[0x4FAE]), (0x2F806,&[0x4FBB]), (0x2F807,&[0x5002]),
        (0x2F808,&[0x507A]), (0x2F809,&[0x5099]), (0x2F80A,&[0x50E7]), (0x2F80B,&[0x50CF]),
        (0x2F80C,&[0x349E]), (0x2F80D,&[0x2063A]), (0x2F80E,&[0x514D]), (0x2F80F,&[0x5154]),
        (0x2F810,&[0x5164]), (0x2F811,&[0x5177]), (0x2F812,&[0x2051C]), (0x2F813,&[0x34B9]),
        (0x2F814,&[0x5167]), (0x2F815,&[0x518D]), (0x2F816,&[0x2054B]), (0x2F817,&[0x5197]),
        (0x2F818,&[0x51A4]), (0x2F819,&[0x4ECC]), (0x2F81A,&[0x51AC]), (0x2F81B,&[0x51B5]),
        (0x2F81C,&[0x291DF]), (0x2F81D,&[0x51F5]), (0x2F81E,&[0x5203]), (0x2F81F,&[0x34DF]),
        (0x2F820,&[0x523B]), (0x2F821,&[0x5246]), (0x2F822,&[0x5272]), (0x2F823,&[0x5277]),
        (0x2F824,&[0x3515]), (0x2F825,&[0x52C7]), (0x2F826,&[0x52C9]), (0x2F827,&[0x52E4]),
        (0x2F828,&[0x52FA]), (0x2F829,&[0x5305]), (0x2F82A,&[0x5306]), (0x2F82B,&[0x5317]),
        (0x2F82C,&[0x5349]), (0x2F82D,&[0x5351]), (0x2F82E,&[0x535A]), (0x2F82F,&[0x5373]),
        (0x2F830,&[0x537D]), (0x2F831,&[0x537F]), (0x2F832,&[0x537F]), (0x2F833,&[0x537F]),
        (0x2F834,&[0x20A2C]), (0x2F835,&[0x7070]), (0x2F836,&[0x53CA]), (0x2F837,&[0x53DF]),
        (0x2F838,&[0x20B63]), (0x2F839,&[0x53EB]), (0x2F83A,&[0x53F1]), (0x2F83B,&[0x5406]),
        (0x2F83C,&[0x549E]), (0x2F83D,&[0x5438]), (0x2F83E,&[0x5448]), (0x2F83F,&[0x5468]),
        (0x2F840,&[0x54A2]), (0x2F841,&[0x54F6]), (0x2F842,&[0x5510]), (0x2F843,&[0x5553]),
        (0x2F844,&[0x5563]), (0x2F845,&[0x5584]), (0x2F846,&[0x5584]), (0x2F847,&[0x5599]),
        (0x2F848,&[0x55AB]), (0x2F849,&[0x55B3]), (0x2F84A,&[0x55C2]), (0x2F84B,&[0x5716]),
        (0x2F84C,&[0x5606]), (0x2F84D,&[0x5717]), (0x2F84E,&[0x5651]), (0x2F84F,&[0x5674]),
        (0x2F850,&[0x5207]), (0x2F851,&[0x58EE]), (0x2F852,&[0x57CE]), (0x2F853,&[0x57F4]),
        (0x2F854,&[0x580D]), (0x2F855,&[0x578B]), (0x2F856,&[0x5832]), (0x2F857,&[0x5831]),
        (0x2F858,&[0x58AC]), (0x2F859,&[0x214E4]), (0x2F85A,&[0x58F2]), (0x2F85B,&[0x58F7]),
        (0x2F85C,&[0x5906]), (0x2F85D,&[0x591A]), (0x2F85E,&[0x5922]), (0x2F85F,&[0x5962]),
        (0x2F860,&[0x216A8]), (0x2F861,&[0x216EA]), (0x2F862,&[0x59EC]), (0x2F863,&[0x5A1B]),
        (0x2F864,&[0x5A27]), (0x2F865,&[0x59D8]), (0x2F866,&[0x5A66]), (0x2F867,&[0x36EE]),
        (0x2F868,&[0x36FC]), (0x2F869,&[0x5B08]), (0x2F86A,&[0x5B3E]), (0x2F86B,&[0x5B3E]),
        (0x2F86C,&[0x219C8]), (0x2F86D,&[0x5BC3]), (0x2F86E,&[0x5BD8]), (0x2F86F,&[0x5BE7]),
        (0x2F870,&[0x5BF3]), (0x2F871,&[0x21B18]), (0x2F872,&[0x5BFF]), (0x2F873,&[0x5C06]),
        (0x2F874,&[0x5F53]), (0x2F875,&[0x5C22]), (0x2F876,&[0x3781]), (0x2F877,&[0x5C60]),
        (0x2F878,&[0x5C6E]), (0x2F879,&[0x5CC0]), (0x2F87A,&[0x5C8D]), (0x2F87B,&[0x21DE4]),
        (0x2F87C,&[0x5D43]), (0x2F87D,&[0x21DE6]), (0x2F87E,&[0x5D6E]), (0x2F87F,&[0x5D6B]),
        (0x2F880,&[0x5D7C]), (0x2F881,&[0x5DE1]), (0x2F882,&[0x5DE2]), (0x2F883,&[0x382F]),
        (0x2F884,&[0x5DFD]), (0x2F885,&[0x5E28]), (0x2F886,&[0x5E3D]), (0x2F887,&[0x5E69]),
        (0x2F888,&[0x3862]), (0x2F889,&[0x22183]), (0x2F88A,&[0x387C]), (0x2F88B,&[0x5EB0]),
        (0x2F88C,&[0x5EB3]), (0x2F88D,&[0x5EB6]), (0x2F88E,&[0x5ECA]), (0x2F88F,&[0x2A392]),
        (0x2F890,&[0x5EFE]), (0x2F891,&[0x22331]), (0x2F892,&[0x22331]), (0x2F893,&[0x8201]),
        (0x2F894,&[0x5F22]), (0x2F895,&[0x5F22]), (0x2F896,&[0x38C7]), (0x2F897,&[0x232B8]),
        (0x2F898,&[0x261DA]), (0x2F899,&[0x5F62]), (0x2F89A,&[0x5F6B]), (0x2F89B,&[0x38E3]),
        (0x2F89C,&[0x5F9A]), (0x2F89D,&[0x5FCD]), (0x2F89E,&[0x5FD7]), (0x2F89F,&[0x5FF9]),
        (0x2F8A0,&[0x6081]), (0x2F8A1,&[0x393A]), (0x2F8A2,&[0x391C]), (0x2F8A3,&[0x6094]),
        (0x2F8A4,&[0x226D4]), (0x2F8A5,&[0x60C7]), (0x2F8A6,&[0x6148]), (0x2F8A7,&[0x614C]),
        (0x2F8A8,&[0x614E]), (0x2F8A9,&[0x614C]), (0x2F8AA,&[0x617A]), (0x2F8AB,&[0x618E]),
        (0x2F8AC,&[0x61B2]), (0x2F8AD,&[0x61A4]), (0x2F8AE,&[0x61AF]), (0x2F8AF,&[0x61DE]),
        (0x2F8B0,&[0x61F2]), (0x2F8B1,&[0x61F6]), (0x2F8B2,&[0x6210]), (0x2F8B3,&[0x621B]),
        (0x2F8B4,&[0x625D]), (0x2F8B5,&[0x62B1]), (0x2F8B6,&[0x62D4]), (0x2F8B7,&[0x6350]),
        (0x2F8B8,&[0x22B0C]), (0x2F8B9,&[0x633D]), (0x2F8BA,&[0x62FC]), (0x2F8BB,&[0x6368]),
        (0x2F8BC,&[0x6383]), (0x2F8BD,&[0x63E4]), (0x2F8BE,&[0x22BF1]), (0x2F8BF,&[0x6422]),
        (0x2F8C0,&[0x63C5]), (0x2F8C1,&[0x63A9]), (0x2F8C2,&[0x3A2E]), (0x2F8C3,&[0x6469]),
        (0x2F8C4,&[0x647E]), (0x2F8C5,&[0x649D]), (0x2F8C6,&[0x6477]), (0x2F8C7,&[0x3A6C]),
        (0x2F8C8,&[0x654F]), (0x2F8C9,&[0x656C]), (0x2F8CA,&[0x2300A]), (0x2F8CB,&[0x65E3]),
        (0x2F8CC,&[0x66F8]), (0x2F8CD,&[0x6649]), (0x2F8CE,&[0x3B19]), (0x2F8CF,&[0x6691]),
        (0x2F8D0,&[0x3B08]), (0x2F8D1,&[0x3AE4]), (0x2F8D2,&[0x5192]), (0x2F8D3,&[0x5195]),
        (0x2F8D4,&[0x6700]), (0x2F8D5,&[0x669C]), (0x2F8D6,&[0x80AD]), (0x2F8D7,&[0x43D9]),
        (0x2F8D8,&[0x6717]), (0x2F8D9,&[0x671B]), (0x2F8DA,&[0x6721]), (0x2F8DB,&[0x675E]),
        (0x2F8DC,&[0x6753]), (0x2F8DD,&[0x233C3]), (0x2F8DE,&[0x3B49]), (0x2F8DF,&[0x67FA]),
        (0x2F8E0,&[0x6785]), (0x2F8E1,&[0x6852]), (0x2F8E2,&[0x6885]), (0x2F8E3,&[0x2346D]),
        (0x2F8E4,&[0x688E]), (0x2F8E5,&[0x681F]), (0x2F8E6,&[0x6914]), (0x2F8E7,&[0x3B9D]),
        (0x2F8E8,&[0x6942]), (0x2F8E9,&[0x69A3]), (0x2F8EA,&[0x69EA]), (0x2F8EB,&[0x6AA8]),
        (0x2F8EC,&[0x236A3]), (0x2F8ED,&[0x6ADB]), (0x2F8EE,&[0x3C18]), (0x2F8EF,&[0x6B21]),
        (0x2F8F0,&[0x238A7]), (0x2F8F1,&[0x6B54]), (0x2F8F2,&[0x3C4E]), (0x2F8F3,&[0x6B72]),
        (0x2F8F4,&[0x6B9F]), (0x2F8F5,&[0x6BBA]), (0x2F8F6,&[0x6BBB]), (0x2F8F7,&[0x23A8D]),
        (0x2F8F8,&[0x21D0B]), (0x2F8F9,&[0x23AFA]), (0x2F8FA,&[0x6C4E]), (0x2F8FB,&[0x23CBC]),
        (0x2F8FC,&[0x6CBF]), (0x2F8FD,&[0x6CCD]), (0x2F8FE,&[0x6C67]), (0x2F8FF,&[0x6D16]),
        (0x2F900,&[0x6D3E]), (0x2F901,&[0x6D77]), (0x2F902,&[0x6D41]), (0x2F903,&[0x6D69]),
        (0x2F904,&[0x6D78]), (0x2F905,&[0x6D85]), (0x2F906,&[0x23D1E]), (0x2F907,&[0x6D34]),
        (0x2F908,&[0x6E2F]), (0x2F909,&[0x6E6E]), (0x2F90A,&[0x3D33]), (0x2F90B,&[0x6ECB]),
        (0x2F90C,&[0x6EC7]), (0x2F90D,&[0x23ED1]), (0x2F90E,&[0x6DF9]), (0x2F90F,&[0x6F6E]),
        (0x2F910,&[0x23F5E]), (0x2F911,&[0x23F8E]), (0x2F912,&[0x6FC6]), (0x2F913,&[0x7039]),
        (0x2F914,&[0x701E]), (0x2F915,&[0x701B]), (0x2F916,&[0x3D96]), (0x2F917,&[0x704A]),
        (0x2F918,&[0x707D]), (0x2F919,&[0x7077]), (0x2F91A,&[0x70AD]), (0x2F91B,&[0x20525]),
        (0x2F91C,&[0x7145]), (0x2F91D,&[0x24263]), (0x2F91E,&[0x719C]), (0x2F91F,&[0x243AB]),
        (0x2F920,&[0x7228]), (0x2F921,&[0x7235]), (0x2F922,&[0x7250]), (0x2F923,&[0x24608]),
        (0x2F924,&[0x7280]), (0x2F925,&[0x7295]), (0x2F926,&[0x24735]), (0x2F927,&[0x24814]),
        (0x2F928,&[0x737A]), (0x2F929,&[0x738B]), (0x2F92A,&[0x3EAC]), (0x2F92B,&[0x73A5]),
        (0x2F92C,&[0x3EB8]), (0x2F92D,&[0x3EB8]), (0x2F92E,&[0x7447]), (0x2F92F,&[0x745C]),
        (0x2F930,&[0x7471]), (0x2F931,&[0x7485]), (0x2F932,&[0x74CA]), (0x2F933,&[0x3F1B]),
        (0x2F934,&[0x7524]), (0x2F935,&[0x24C36]), (0x2F936,&[0x753E]), (0x2F937,&[0x24C92]),
        (0x2F938,&[0x7570]), (0x2F939,&[0x2219F]), (0x2F93A,&[0x7610]), (0x2F93B,&[0x24FA1]),
        (0x2F93C,&[0x24FB8]), (0x2F93D,&[0x25044]), (0x2F93E,&[0x3FFC]), (0x2F93F,&[0x4008]),
        (0x2F940,&[0x76F4]), (0x2F941,&[0x250F3]), (0x2F942,&[0x250F2]), (0x2F943,&[0x25119]),
        (0x2F944,&[0x25133]), (0x2F945,&[0x771E]), (0x2F946,&[0x771F]), (0x2F947,&[0x771F]),
        (0x2F948,&[0x774A]), (0x2F949,&[0x4039]), (0x2F94A,&[0x778B]), (0x2F94B,&[0x4046]),
        (0x2F94C,&[0x4096]), (0x2F94D,&[0x2541D]), (0x2F94E,&[0x784E]), (0x2F94F,&[0x788C]),
        (0x2F950,&[0x78CC]), (0x2F951,&[0x40E3]), (0x2F952,&[0x25626]), (0x2F953,&[0x7956]),
        (0x2F954,&[0x2569A]), (0x2F955,&[0x256C5]), (0x2F956,&[0x798F]), (0x2F957,&[0x79EB]),
        (0x2F958,&[0x412F]), (0x2F959,&[0x7A40]), (0x2F95A,&[0x7A4A]), (0x2F95B,&[0x7A4F]),
        (0x2F95C,&[0x2597C]), (0x2F95D,&[0x25AA7]), (0x2F95E,&[0x25AA7]), (0x2F95F,&[0x7AEE]),
        (0x2F960,&[0x4202]), (0x2F961,&[0x25BAB]), (0x2F962,&[0x7BC6]), (0x2F963,&[0x7BC9]),
        (0x2F964,&[0x4227]), (0x2F965,&[0x25C80]), (0x2F966,&[0x7CD2]), (0x2F967,&[0x42A0]),
        (0x2F968,&[0x7CE8]), (0x2F969,&[0x7CE3]), (0x2F96A,&[0x7D00]), (0x2F96B,&[0x25F86]),
        (0x2F96C,&[0x7D63]), (0x2F96D,&[0x4301]), (0x2F96E,&[0x7DC7]), (0x2F96F,&[0x7E02]),
        (0x2F970,&[0x7E45]), (0x2F971,&[0x4334]), (0x2F972,&[0x26228]), (0x2F973,&[0x26247]),
        (0x2F974,&[0x4359]), (0x2F975,&[0x262D9]), (0x2F976,&[0x7F7A]), (0x2F977,&[0x2633E]),
        (0x2F978,&[0x7F95]), (0x2F979,&[0x7FFA]), (0x2F97A,&[0x8005]), (0x2F97B,&[0x264DA]),
        (0x2F97C,&[0x26523]), (0x2F97D,&[0x8060]), (0x2F97E,&[0x265A8]), (0x2F97F,&[0x8070]),
        (0x2F980,&[0x2335F]), (0x2F981,&[0x43D5]), (0x2F982,&[0x80B2]), (0x2F983,&[0x8103]),
        (0x2F984,&[0x440B]), (0x2F985,&[0x813E]), (0x2F986,&[0x5AB5]), (0x2F987,&[0x267A7]),
        (0x2F988,&[0x267B5]), (0x2F989,&[0x23393]), (0x2F98A,&[0x2339C]), (0x2F98B,&[0x8201]),
        (0x2F98C,&[0x8204]), (0x2F98D,&[0x8F9E]), (0x2F98E,&[0x446B]), (0x2F98F,&[0x8291]),
        (0x2F990,&[0x828B]), (0x2F991,&[0x829D]), (0x2F992,&[0x52B3]), (0x2F993,&[0x82B1]),
        (0x2F994,&[0x82B3]), (0x2F995,&[0x82BD]), (0x2F996,&[0x82E6]), (0x2F997,&[0x26B3C]),
        (0x2F998,&[0x82E5]), (0x2F999,&[0x831D]), (0x2F99A,&[0x8363]), (0x2F99B,&[0x83AD]),
        (0x2F99C,&[0x8323]), (0x2F99D,&[0x83BD]), (0x2F99E,&[0x83E7]), (0x2F99F,&[0x8457]),
        (0x2F9A0,&[0x8353]), (0x2F9A1,&[0x83CA]), (0x2F9A2,&[0x83CC]), (0x2F9A3,&[0x83DC]),
        (0x2F9A4,&[0x26C36]), (0x2F9A5,&[0x26D6B]), (0x2F9A6,&[0x26CD5]), (0x2F9A7,&[0x452B]),
        (0x2F9A8,&[0x84F1]), (0x2F9A9,&[0x84F3]), (0x2F9AA,&[0x8516]), (0x2F9AB,&[0x273CA]),
        (0x2F9AC,&[0x8564]), (0x2F9AD,&[0x26F2C]), (0x2F9AE,&[0x455D]), (0x2F9AF,&[0x4561]),
        (0x2F9B0,&[0x26FB1]), (0x2F9B1,&[0x270D2]), (0x2F9B2,&[0x456B]), (0x2F9B3,&[0x8650]),
        (0x2F9B4,&[0x865C]), (0x2F9B5,&[0x8667]), (0x2F9B6,&[0x8669]), (0x2F9B7,&[0x86A9]),
        (0x2F9B8,&[0x8688]), (0x2F9B9,&[0x870E]), (0x2F9BA,&[0x86E2]), (0x2F9BB,&[0x8779]),
        (0x2F9BC,&[0x8728]), (0x2F9BD,&[0x876B]), (0x2F9BE,&[0x8786]), (0x2F9BF,&[0x45D7]),
        (0x2F9C0,&[0x87E1]), (0x2F9C1,&[0x8801]), (0x2F9C2,&[0x45F9]), (0x2F9C3,&[0x8860]),
        (0x2F9C4,&[0x8863]), (0x2F9C5,&[0x27667]), (0x2F9C6,&[0x88D7]), (0x2F9C7,&[0x88DE]),
        (0x2F9C8,&[0x4635]), (0x2F9C9,&[0x88FA]), (0x2F9CA,&[0x34BB]), (0x2F9CB,&[0x278AE]),
        (0x2F9CC,&[0x27966]), (0x2F9CD,&[0x46BE]), (0x2F9CE,&[0x46C7]), (0x2F9CF,&[0x8AA0]),
        (0x2F9D0,&[0x8AED]), (0x2F9D1,&[0x8B8A]), (0x2F9D2,&[0x8C55]), (0x2F9D3,&[0x27CA8]),
        (0x2F9D4,&[0x8CAB]), (0x2F9D5,&[0x8CC1]), (0x2F9D6,&[0x8D1B]), (0x2F9D7,&[0x8D77]),
        (0x2F9D8,&[0x27F2F]), (0x2F9D9,&[0x20804]), (0x2F9DA,&[0x8DCB]), (0x2F9DB,&[0x8DBC]),
        (0x2F9DC,&[0x8DF0]), (0x2F9DD,&[0x208DE]), (0x2F9DE,&[0x8ED4]), (0x2F9DF,&[0x8F38]),
        (0x2F9E0,&[0x285D2]), (0x2F9E1,&[0x285ED]), (0x2F9E2,&[0x9094]), (0x2F9E3,&[0x90F1]),
        (0x2F9E4,&[0x9111]), (0x2F9E5,&[0x2872E]), (0x2F9E6,&[0x911B]), (0x2F9E7,&[0x9238]),
        (0x2F9E8,&[0x92D7]), (0x2F9E9,&[0x92D8]), (0x2F9EA,&[0x927C]), (0x2F9EB,&[0x93F9]),
        (0x2F9EC,&[0x9415]), (0x2F9ED,&[0x28BFA]), (0x2F9EE,&[0x958B]), (0x2F9EF,&[0x4995]),
        (0x2F9F0,&[0x95B7]), (0x2F9F1,&[0x28D77]), (0x2F9F2,&[0x49E6]), (0x2F9F3,&[0x96C3]),
        (0x2F9F4,&[0x5DB2]), (0x2F9F5,&[0x9723]), (0x2F9F6,&[0x29145]), (0x2F9F7,&[0x2921A]),
        (0x2F9F8,&[0x4A6E]), (0x2F9F9,&[0x4A76]), (0x2F9FA,&[0x97E0]), (0x2F9FB,&[0x2940A]),
        (0x2F9FC,&[0x4AB2]), (0x2F9FD,&[0x29496]), (0x2F9FE,&[0x980B]), (0x2F9FF,&[0x980B]),
        (0x2FA00,&[0x9829]), (0x2FA01,&[0x295B6]), (0x2FA02,&[0x98E2]), (0x2FA03,&[0x4B33]),
        (0x2FA04,&[0x9929]), (0x2FA05,&[0x99A7]), (0x2FA06,&[0x99C2]), (0x2FA07,&[0x99FE]),
        (0x2FA08,&[0x4BCE]), (0x2FA09,&[0x29B30]), (0x2FA0A,&[0x9B12]), (0x2FA0B,&[0x9C40]),
        (0x2FA0C,&[0x9CFD]), (0x2FA0D,&[0x4CCE]), (0x2FA0E,&[0x4CED]), (0x2FA0F,&[0x9D67]),
        (0x2FA10,&[0x2A0CE]), (0x2FA11,&[0x4CF8]), (0x2FA12,&[0x2A105]), (0x2FA13,&[0x2A20E]),
        (0x2FA14,&[0x2A291]), (0x2FA15,&[0x9EBB]), (0x2FA16,&[0x4D56]), (0x2FA17,&[0x9EF9]),
        (0x2FA18,&[0x9EFE]), (0x2FA19,&[0x9F05]), (0x2FA1A,&[0x9F0F]), (0x2FA1B,&[0x9F16]),
        (0x2FA1C,&[0x9F3B]), (0x2FA1D,&[0x2A600]),
    ];
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broken_json::parse_standard_json;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// mulberry32, as in the JS tests.
    struct Rng(u32);
    impl Rng {
        fn next(&mut self) -> f64 {
            self.0 = self.0.wrapping_add(0x6d2b_79f5);
            let s = self.0;
            let mut t = (s ^ (s >> 15)).wrapping_mul(1 | s);
            t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
            f64::from(t ^ (t >> 14)) / 4_294_967_296.0
        }
        fn int(&mut self, lo: i64, hi: i64) -> i64 {
            lo + (self.next() * (hi - lo + 1) as f64).floor() as i64
        }
    }

    /// Independent oracle (Hinnant's days_from_civil) -> JDN.
    fn oracle_jdn(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468 + 2_440_588
    }

    fn iso_to_jdn(iso: &str) -> i64 {
        let b = iso.as_bytes();
        gregorian_to_jdn(num(&b[0..4]), num(&b[5..7]), num(&b[8..10]))
    }

    fn random_iso_between(r: &mut Rng, lo: &str, hi: &str) -> String {
        jdn_to_iso(r.int(iso_to_jdn(lo), iso_to_jdn(&hi[..10]))).unwrap()
    }

    fn to(iso: &str, id: &str) -> String {
        to_format(iso, id).unwrap_or_else(|e| panic!("to_format({iso:?}, {id}): {e}"))
    }

    fn from(v: &str, id: &str) -> String {
        from_format(v, id).unwrap_or_else(|e| panic!("from_format({v:?}, {id}): {e}"))
    }

    fn throws_code(r: Result<impl std::fmt::Debug, EsotericDateError>, code: &str, needle: &str) {
        match r {
            Ok(v) => panic!("expected {code}, got Ok({v:?})"),
            Err(e) => {
                assert_eq!(e.code, code, "{}", e.message);
                assert!(
                    e.message.contains(needle),
                    "{:?} lacks {needle:?}",
                    e.message
                );
            }
        }
    }

    fn fmt(id: &str) -> &'static DateFormatInfo {
        FORMATS.iter().find(|f| f.id == id).unwrap()
    }

    fn s(x: &str) -> JsonValue {
        JsonValue::String(x.to_string())
    }

    fn get<'a>(v: &'a JsonValue, path: &[&str]) -> &'a JsonValue {
        let mut cur = v;
        for p in path {
            cur = match cur {
                JsonValue::Object(e) => &e.iter().find(|(k, _)| k == p).unwrap().1,
                JsonValue::Array(a) => &a[p.parse::<usize>().unwrap()],
                _ => panic!("cannot index {p}"),
            };
        }
        cur
    }

    // -----------------------------------------------------------------------
    // Golden table (generated from the JS reference)
    // -----------------------------------------------------------------------

    const GOLDEN: &str = include_str!("../tests/fixtures/esoteric_dates_golden.tsv");

    fn unescape(f: &str) -> String {
        let mut out = String::with_capacity(f.len());
        let mut it = f.chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                match it.next() {
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    other => panic!("bad escape {other:?}"),
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    type Outcome = Result<String, (String, String)>;

    fn expand(o: &str, input: &str, dict: &[String]) -> Outcome {
        if let Some(v) = o.strip_prefix('=') {
            return Ok(v.to_string());
        }
        let rest = o
            .strip_prefix('!')
            .unwrap_or_else(|| panic!("bad outcome {o:?}"));
        let (code, msg) = rest.split_once(' ').unwrap();
        let msg = match msg.strip_prefix('@') {
            Some(n) => dict[n.parse::<usize>().unwrap()].replace("{IN}", input),
            None => msg.to_string(),
        };
        Err((code.to_string(), msg))
    }

    fn got<T: ToString>(r: Result<T, EsotericDateError>) -> Outcome {
        r.map(|v| v.to_string())
            .map_err(|e| (e.code.to_string(), e.message))
    }

    fn opt(v: &Option<String>) -> JsonValue {
        v.as_ref().map_or(JsonValue::Null, |x| s(x))
    }

    fn report_json(r: &RolloverReport) -> JsonValue {
        JsonValue::Array(vec![
            s(&r.format),
            s(r.y2k),
            s(&r.before.iso),
            opt(&r.before.encoded),
            opt(&r.before.decoded),
            opt(&r.before.error),
            s(&r.after.iso),
            opt(&r.after.encoded),
            opt(&r.after.decoded),
            opt(&r.after.error),
            r.elapsed_days.map_or(JsonValue::Null, JsonValue::Int),
            JsonValue::Bool(r.survived),
            s(&r.verdict),
        ])
    }

    fn transcoded_json(t: &Transcoded) -> JsonValue {
        JsonValue::Object(vec![
            ("value".into(), t.value.clone()),
            ("converted".into(), JsonValue::Int(t.converted as i64)),
            (
                "skipped".into(),
                JsonValue::Array(
                    t.skipped
                        .iter()
                        .map(|(p, v, e)| {
                            JsonValue::Object(vec![
                                ("path".into(), s(p)),
                                ("value".into(), s(v)),
                                ("error".into(), s(e)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    fn info_json(f: &DateFormatInfo) -> JsonValue {
        JsonValue::Object(vec![
            ("id".into(), s(f.id)),
            ("name".into(), s(f.name)),
            ("example".into(), s(f.example)),
            ("description".into(), s(f.description)),
            ("lossy".into(), JsonValue::Bool(f.lossy)),
            ("y2k".into(), s(if f.y2k_broken { "broken" } else { "ok" })),
            (
                "kind".into(),
                s(if f.datetime { "datetime" } else { "date" }),
            ),
        ])
    }

    /// Compare a JSON-valued outcome structurally.
    fn json_outcome(
        r: Result<JsonValue, EsotericDateError>,
    ) -> Result<JsonValue, (String, String)> {
        r.map_err(|e| (e.code.to_string(), e.message))
    }

    fn expected_json(o: Outcome) -> Result<JsonValue, (String, String)> {
        o.map(|j| parse_standard_json(&j).unwrap())
    }

    #[test]
    fn golden_table_matches_js_reference() {
        let mut dict: Vec<String> = Vec::new();
        let mut checks = 0usize;
        let mut rows = 0usize;
        let mut failures: Vec<String> = Vec::new();
        let mut check =
            |what: String, exp: &dyn std::fmt::Debug, act: &dyn std::fmt::Debug, ok: bool| {
                checks += 1;
                if !ok && failures.len() < 40 {
                    failures.push(format!("{what}\n   expected {exp:?}\n   actual   {act:?}"));
                }
            };
        for line in GOLDEN.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            rows += 1;
            let f: Vec<String> = line.split('\t').map(unescape).collect();
            match f[0].as_str() {
                "D" => {
                    assert_eq!(f[1].parse::<usize>().unwrap(), dict.len());
                    dict.push(f[2].clone());
                }
                "M" => {
                    let exp = expected_json(expand(&f[3], "", &dict));
                    let act = json_outcome(codec_for(&f[1]).map(|c| info_json(c.info)));
                    check(format!("FORMATS {}", f[1]), &exp, &act, exp == act);
                }
                "T" => {
                    let iso = &f[1];
                    assert_eq!(f.len(), 2 + 2 * FORMATS.len(), "T row width");
                    for (i, fi) in FORMATS.iter().enumerate() {
                        let exp = expand(&f[2 + 2 * i], iso, &dict);
                        let act = got(to_format(iso, fi.id));
                        check(
                            format!("to_format({iso:?}, {})", fi.id),
                            &exp,
                            &act,
                            exp == act,
                        );
                        let dec = &f[3 + 2 * i];
                        if dec == "-" {
                            continue;
                        }
                        let enc = exp.clone().unwrap_or_default();
                        let exp = if dec == "~" {
                            Ok(iso.clone())
                        } else {
                            expand(dec, &enc, &dict)
                        };
                        let act = got(from_format(&enc, fi.id));
                        check(
                            format!("from_format({enc:?}, {})", fi.id),
                            &exp,
                            &act,
                            exp == act,
                        );
                    }
                }
                "F" => {
                    let exp = expand(&f[3], &f[2], &dict);
                    let act = got(from_format(&f[2], &f[1]));
                    check(
                        format!("from_format({:?}, {})", f[2], f[1]),
                        &exp,
                        &act,
                        exp == act,
                    );
                }
                "X" => {
                    let exp = expand(&f[3], &f[2], &dict);
                    let act = got(to_format(&f[2], &f[1]));
                    check(
                        format!("to_format({:?}, {})", f[2], f[1]),
                        &exp,
                        &act,
                        exp == act,
                    );
                }
                "W" => {
                    let exp = expand(&f[3], &f[2], &dict);
                    let act = got(weekday_for(&f[2]));
                    check(format!("weekday_for({:?})", f[2]), &exp, &act, exp == act);
                }
                "Y" => {
                    let exp = expected_json(expand(&f[3], &f[2], &dict));
                    let act = json_outcome(y2k_rollover(&f[2], &f[1]).map(|r| report_json(&r)));
                    check(
                        format!("y2k_rollover({:?}, {})", f[2], f[1]),
                        &exp,
                        &act,
                        exp == act,
                    );
                }
                "J" | "U" => {
                    let input = parse_standard_json(&f[2]).unwrap();
                    let exp = expected_json(expand(&f[3], &f[2], &dict));
                    let r = if f[0] == "J" {
                        transcode_json(&input, &f[1])
                    } else {
                        untranscode_json(&input, &f[1])
                    };
                    let act = json_outcome(r.map(|t| transcoded_json(&t)));
                    check(
                        format!("{}({}, {})", f[0], f[2], f[1]),
                        &exp,
                        &act,
                        exp == act,
                    );
                }
                k => panic!("unknown row kind {k}"),
            }
        }
        assert!(rows > 3000, "golden table too small: {rows}");
        assert!(
            failures.is_empty(),
            "{} of {checks} golden checks failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
        eprintln!("golden: {rows} rows, {checks} checks, all match");
    }

    // -----------------------------------------------------------------------
    // Ported JS tests
    // -----------------------------------------------------------------------

    #[test]
    fn gregorian_jdn_agrees_with_oracle() {
        let mut r = Rng(1);
        for _ in 0..20000 {
            let y = r.int(1, 9999);
            let m = r.int(1, 12);
            let d = r.int(1, 28);
            let jdn = gregorian_to_jdn(y, m, d);
            assert_eq!(jdn, oracle_jdn(y, m, d), "{y}-{m}-{d}");
            assert_eq!(jdn_to_gregorian(jdn), (y, m, d));
            assert_eq!(
                jdn_to_iso(jdn).unwrap(),
                format!("{}-{}-{}", pad(y, 4), pad(m, 2), pad(d, 2))
            );
        }
        for iso in [
            "1900-02-28",
            "1900-03-01",
            "2000-02-29",
            "2100-02-28",
            "0004-02-29",
            "9999-12-31",
            "0001-01-01",
        ] {
            let b = iso.as_bytes();
            assert_eq!(
                iso_to_jdn(iso),
                oracle_jdn(num(&b[0..4]), num(&b[5..7]), num(&b[8..10]))
            );
        }
    }

    #[test]
    fn doomsday_agrees_with_day_count() {
        let mut r = Rng(2);
        for _ in 0..5000 {
            let iso = random_iso_between(&mut r, "0001-01-01", "9999-12-31");
            let wd = WEEKDAYS[(iso_to_jdn(&iso) + 1).rem_euclid(7) as usize];
            assert_eq!(weekday_for(&iso).unwrap(), wd, "{iso}");
        }
        assert_eq!(weekday_for("2026-11-29").unwrap(), "Sunday");
        assert_eq!(weekday_for("1582-10-15").unwrap(), "Friday");
        assert_eq!(weekday_for("2000-02-29").unwrap(), "Tuesday");
        assert_eq!(weekday_for("1999-12-31T23:59:59Z").unwrap(), "Friday");
    }

    #[test]
    fn formats_metadata() {
        let ids: Vec<&str> = FORMATS.iter().map(|f| f.id).collect();
        assert_eq!(
            ids,
            [
                "julian",
                "jdn",
                "mjd",
                "lilian",
                "yyddd",
                "cyyddd",
                "yyyyddd",
                "yymmdd",
                "mmddyy",
                "ddmmyy",
                "excel1900",
                "excel1904",
                "unix32",
                "vms",
                "comp3",
                "ebcdic-zoned",
                "roman",
                "french-republican",
            ]
        );
        for (i, f) in FORMATS.iter().enumerate() {
            assert!(!f.example.is_empty(), "{} has an example", f.id);
            let src = if f.datetime {
                "1999-12-31T23:59:59Z"
            } else if CODECS[i].2 < "1999" {
                "1799-11-09"
            } else {
                "1999-12-31"
            };
            assert_eq!(to_format(src, f.id).unwrap(), f.example, "{}", f.id);
            assert_eq!(
                f.datetime,
                matches!(CODECS[i].0, Codec::Unix32 | Codec::Vms)
            );
        }
        let broken: Vec<&str> = FORMATS
            .iter()
            .filter(|f| f.y2k_broken)
            .map(|f| f.id)
            .collect();
        assert_eq!(broken, ["yyddd", "yymmdd", "mmddyy", "ddmmyy", "comp3"]);
        let lossy: Vec<&str> = FORMATS.iter().filter(|f| f.lossy).map(|f| f.id).collect();
        assert_eq!(lossy, broken);
        assert_eq!(fmt("roman").example, "MCMXCIX-XII-XXXI");
        assert_eq!(fmt("julian").example, "JULIAN 1999-12-18");
        assert_eq!(fmt("comp3").example, "0991231C");
        throws_code(
            to_format("2000-01-01", "iso8601"),
            "E-FORMAT-UNKNOWN",
            "Supported: julian, jdn,",
        );
    }

    #[test]
    fn jdn_mjd_lilian_reference_values() {
        assert_eq!(to("2000-01-01", "jdn"), "2451545");
        assert_eq!(from("2451545", "jdn"), "2000-01-01");
        assert_eq!(to("1970-01-01", "jdn"), "2440588");
        assert_eq!(to("1858-11-17", "mjd"), "0");
        assert_eq!(to("2000-01-01", "mjd"), "51544");
        assert_eq!(to("1858-11-16", "mjd"), "-1");
        assert_eq!(from("-1", "mjd"), "1858-11-16");
        assert_eq!(to("1582-10-15", "lilian"), "1");
        assert_eq!(to("2000-01-01", "lilian"), "152385");
        assert_eq!(from("1", "lilian"), "1582-10-15");
        throws_code(to_format("1582-10-14", "lilian"), "E-DATE-RANGE", "CEEDAYS");
        throws_code(from_format("0", "lilian"), "E-FORMAT", "");
    }

    #[test]
    fn julian_calendar_reference_values() {
        assert_eq!(to("2000-01-01", "julian"), "JULIAN 1999-12-19");
        assert_eq!(to("1999-12-31", "julian"), "JULIAN 1999-12-18");
        assert_eq!(to("1582-10-15", "julian"), "JULIAN 1582-10-05");
        assert_eq!(from("JULIAN 1582-10-04", "julian"), "1582-10-14");
        assert_eq!(from("JULIAN 1900-02-29", "julian"), "1900-03-13");
        assert_eq!(from("JULIAN 1900-02-28", "julian"), "1900-03-12");
        assert_eq!(to("1900-02-28", "julian"), "JULIAN 1900-02-16");
        assert_eq!(to("2100-03-14", "julian"), "JULIAN 2100-02-29");
        assert_eq!(to("0250-06-15", "julian"), "JULIAN 0250-06-15");
        assert_eq!(to("0150-06-15", "julian"), "JULIAN 0150-06-16");
        assert_eq!(to("0001-01-01", "julian"), "JULIAN 0001-01-03");
        throws_code(
            from_format("JULIAN 0001-01-01", "julian"),
            "E-DATE-RANGE",
            "",
        );
        throws_code(
            from_format("JULIAN 1901-02-29", "julian"),
            "E-DATE-INVALID",
            "",
        );
    }

    #[test]
    fn julian_century_offset_formula() {
        let mut r = Rng(3);
        for _ in 0..5000 {
            let y = r.int(2, 9990);
            let m = r.int(1, 12);
            let d = r.int(1, 28);
            let yc = if m >= 3 { y } else { y - 1 };
            let offset = yc.div_euclid(100) - yc.div_euclid(400) - 2;
            assert_eq!(
                julian_to_jdn(y, m, d),
                oracle_jdn(y, m, d) + offset,
                "Julian {y}-{m}-{d}"
            );
            assert_eq!(jdn_to_julian(julian_to_jdn(y, m, d)), (y, m, d));
        }
    }

    #[test]
    fn mainframe_ordinal_dates() {
        assert_eq!(to("1999-12-31", "yyddd"), "99365");
        assert_eq!(to("2000-01-01", "yyddd"), "00001");
        assert_eq!(from("00001", "yyddd"), "1900-01-01");
        assert_eq!(to("2000-12-31", "yyddd"), "00366");
        throws_code(
            from_format("00366", "yyddd"),
            "E-DATE-INVALID",
            "day 366 of 1900 does not exist",
        );

        assert_eq!(to("2026-11-29", "cyyddd"), "126333");
        assert_eq!(from("126333", "cyyddd"), "2026-11-29");
        assert_eq!(to("1999-12-31", "cyyddd"), "099365");
        assert_eq!(from("99365", "cyyddd"), "1999-12-31");
        assert_eq!(from("100001", "cyyddd"), "2000-01-01");
        assert_eq!(from("100366", "cyyddd"), "2000-12-31");
        throws_code(
            to_format("1899-12-31", "cyyddd"),
            "E-DATE-RANGE",
            "single century digit",
        );
        throws_code(to_format("2900-01-01", "cyyddd"), "E-DATE-RANGE", "");
        let mut y = 1900;
        while y <= 2899 {
            let iso = format!("{y}-03-01");
            assert_eq!(from(&to(&iso, "cyyddd"), "cyyddd"), iso);
            y += 37;
        }
        assert_eq!(to("2026-11-29", "yyyyddd"), "2026333");
        assert_eq!(from("2024366", "yyyyddd"), "2024-12-31");
        throws_code(from_format("2023366", "yyyyddd"), "E-DATE-INVALID", "");
    }

    #[test]
    fn two_digit_civil_formats_collapse_2000_into_1900() {
        for (id, enc) in [
            ("yymmdd", "000101"),
            ("mmddyy", "010100"),
            ("ddmmyy", "010100"),
        ] {
            assert_eq!(to("2000-01-01", id), enc);
            assert_eq!(from(enc, id), "1900-01-01");
        }
        assert_eq!(to("1999-12-31", "mmddyy"), "123199");
        assert_eq!(to("1999-12-31", "ddmmyy"), "311299");
        assert_eq!(to("2026-11-29", "yymmdd"), "261129");
        assert_eq!(from("261129", "yymmdd"), "1926-11-29");
        throws_code(
            from_format("000229", "yymmdd"),
            "E-DATE-INVALID",
            "1900-02-29 does not exist",
        );
        throws_code(
            from_format("131299", "mmddyy"),
            "E-DATE-INVALID",
            "month 13",
        );
    }

    #[test]
    fn excel_1900_lotus_bug_and_1904() {
        assert_eq!(to("1900-01-01", "excel1900"), "1");
        assert_eq!(to("1900-02-28", "excel1900"), "59");
        assert_eq!(to("1900-03-01", "excel1900"), "61");
        assert_eq!(from("61", "excel1900"), "1900-03-01");
        assert_eq!(from("59", "excel1900"), "1900-02-28");
        assert_eq!(
            gregorian_to_jdn(2026, 11, 29) - gregorian_to_jdn(1899, 12, 30),
            46355
        );
        assert_eq!(to("2026-11-29", "excel1900"), "46355");
        assert_eq!(to("2000-01-01", "excel1900"), "36526");
        assert_eq!(from("2958465", "excel1900"), "9999-12-31");
        throws_code(
            from_format("60", "excel1900"),
            "E-EXCEL-PHANTOM",
            "1900-02-29",
        );
        throws_code(from_format("0", "excel1900"), "E-FORMAT", "");
        throws_code(
            to_format("1899-12-31", "excel1900"),
            "E-DATE-RANGE",
            "########",
        );
        for jd in gregorian_to_jdn(1900, 1, 1)..gregorian_to_jdn(1901, 1, 1) {
            assert_ne!(to(&jdn_to_iso(jd).unwrap(), "excel1900"), "60");
        }
        assert_eq!(to("1904-01-01", "excel1904"), "0");
        assert_eq!(to("2026-11-29", "excel1904"), "44893");
        assert_eq!(
            gregorian_to_jdn(2026, 11, 29) - gregorian_to_jdn(1904, 1, 1),
            44893
        );
        assert_eq!(from("44893", "excel1904"), "2026-11-29");
        throws_code(to_format("1903-12-31", "excel1904"), "E-DATE-RANGE", "");
    }

    #[test]
    fn unix32_limits_and_y2038() {
        assert_eq!(to("1970-01-01T00:00:00Z", "unix32"), "0");
        assert_eq!(to("1970-01-01", "unix32"), "0");
        assert_eq!(to("2038-01-19T03:14:07Z", "unix32"), "2147483647");
        assert_eq!(from("2147483647", "unix32"), "2038-01-19T03:14:07Z");
        throws_code(
            to_format("2038-01-19T03:14:08Z", "unix32"),
            "E-Y2038",
            "overflows a signed 32-bit time_t",
        );
        throws_code(from_format("2147483648", "unix32"), "E-Y2038", "");
        assert_eq!(to("1901-12-13T20:45:52Z", "unix32"), "-2147483648");
        assert_eq!(from("-2147483648", "unix32"), "1901-12-13T20:45:52Z");
        throws_code(
            to_format("1901-12-13T20:45:51Z", "unix32"),
            "E-Y2038",
            "underflows",
        );
        assert_eq!(from("-1", "unix32"), "1969-12-31T23:59:59Z");
        assert_eq!(to("2000-01-01T02:00:00.999+02:00", "unix32"), "946684800");
        assert_eq!(to("1999-12-31T23:59:59Z", "unix32"), "946684799");
    }

    #[test]
    fn openvms_ticks() {
        assert_eq!(to("1858-11-17T00:00:00Z", "vms"), "0");
        assert_eq!(from("0", "vms"), "1858-11-17T00:00:00Z");
        assert_eq!(
            to("1970-01-01T00:00:00Z", "vms"),
            (40587u64 * 864_000_000_000).to_string()
        );
        assert_eq!(
            to("1970-01-01T00:00:00.0000001Z", "vms"),
            "35067168000000001"
        );
        assert_eq!(
            from("35067168000000001", "vms"),
            "1970-01-01T00:00:00.0000001Z"
        );
        assert_eq!(
            to("9999-12-31T23:59:59.9999999Z", "vms"),
            ((2_973_483u64 + 1) * 864_000_000_000 - 1).to_string()
        );
        throws_code(
            to_format("1858-11-16T23:59:59Z", "vms"),
            "E-DATE-RANGE",
            "delta time",
        );
        throws_code(from_format("-5", "vms"), "E-FORMAT", "");
    }

    #[test]
    fn comp3_and_ebcdic_zoned() {
        assert_eq!(to("1999-12-31", "comp3"), "0991231C");
        assert_eq!(from("0991231C", "comp3"), "1999-12-31");
        assert_eq!(from("0991231f", "comp3"), "1999-12-31");
        assert_eq!(to("2000-01-01", "comp3"), "0000101C");
        assert_eq!(from("0000101C", "comp3"), "1900-01-01");
        throws_code(from_format("0991231D", "comp3"), "E-COMP3-SIGN", "negative");
        throws_code(from_format("09912317", "comp3"), "E-COMP3-SIGN", "");

        assert_eq!(to("1999-12-31", "ebcdic-zoned"), "F1F9F9F9F1F2F3C1");
        assert_eq!(to("2026-11-29", "ebcdic-zoned"), "F2F0F2F6F1F1F2C9");
        assert_eq!(from("F2F0F2F6F1F1F2C9", "ebcdic-zoned"), "2026-11-29");
        assert_eq!(from("F2F0F0F0F0F1F0C1", "ebcdic-zoned"), "2000-01-01");
        throws_code(
            from_format("F1F9F9F9F1F2F3D1", "ebcdic-zoned"),
            "E-ZONED-SIGN",
            "",
        );
        throws_code(
            from_format("F1F9F9F9F0F2F3C0", "ebcdic-zoned"),
            "E-DATE-INVALID",
            "",
        );
    }

    #[test]
    fn roman_numeral_dates() {
        assert_eq!(to("1999-12-31", "roman"), "MCMXCIX-XII-XXXI");
        assert_eq!(to("2026-11-29", "roman"), "MMXXVI-XI-XXIX");
        assert_eq!(from("MMXXVI-XI-XXIX", "roman"), "2026-11-29");
        assert_eq!(to("3999-12-31", "roman"), "MMMCMXCIX-XII-XXXI");
        throws_code(to_format("4000-01-01", "roman"), "E-DATE-RANGE", "vinculum");
        throws_code(
            from_format("MCMXCVIIII-XII-XXXI", "roman"),
            "E-ROMAN-INVALID",
            "",
        );
        throws_code(from_format("MCM-II-XXIX", "roman"), "E-DATE-INVALID", "");
        for n in 1..=3999 {
            assert_eq!(from_roman(&to_roman(n).unwrap()).unwrap(), n);
        }
        throws_code(to_roman(4000), "E-ROMAN-RANGE", "vinculum");
    }

    #[test]
    fn french_republican_calendar() {
        let fr = "french-republican";
        assert_eq!(to("1792-09-22", fr), "1 Vendémiaire an I");
        assert_eq!(from("1 Vendémiaire an I", fr), "1792-09-22");
        assert_eq!(from("1er vendémiaire an I", fr), "1792-09-22");
        assert_eq!(from("18 Brumaire an VIII", fr), "1799-11-09");
        assert_eq!(from("9 Thermidor an II", fr), "1794-07-27");
        assert_eq!(from("13 Vendémiaire an IV", fr), "1795-10-05");
        assert_eq!(to("1799-12-31", fr), "10 Nivôse an VIII");
        assert_eq!(from("10 Nivo\u{302}se an VIII", fr), "1799-12-31"); // NFD input
        assert_eq!(to("1795-09-22", fr), "jour de la Révolution an III");
        assert_eq!(to("1795-09-23", fr), "1 Vendémiaire an IV");
        assert_eq!(to("1794-09-21", fr), "jour des Récompenses an II");
        throws_code(
            from_format("jour de la Révolution an II", fr),
            "E-DATE-INVALID",
            "sextile",
        );
        assert_eq!(to("1805-12-31", fr), "10 Nivôse an XIV");
        throws_code(to_format("1806-01-01", fr), "E-DATE-RANGE", "abolished");
        throws_code(
            from_format("11 Nivôse an XIV", fr),
            "E-FRENCH-RANGE",
            "abolished",
        );
        throws_code(to_format("1792-09-21", fr), "E-DATE-RANGE", "ancien régime");
        throws_code(to_format("2000-01-01", fr), "E-DATE-RANGE", "");
        throws_code(from_format("31 Nivôse an II", fr), "E-DATE-INVALID", "");
    }

    #[test]
    fn round_trip_non_lossy_formats() {
        let mut r = Rng(42);
        for (i, f) in FORMATS.iter().enumerate().filter(|(_, f)| !f.lossy) {
            let (min, max) = (CODECS[i].1, CODECS[i].2);
            let lo = if min < "0100-01-01" {
                "0100-01-01"
            } else {
                min
            };
            if !f.datetime {
                let mut samples = vec![min.to_string(), max[..10].to_string()];
                for y in [1600, 1700, 1900, 2000, 2100, 2400] {
                    for md in ["02-28", "03-01", "12-31", "01-01"] {
                        samples.push(format!("{y}-{md}"));
                    }
                }
                samples.extend(["2000-02-29", "2024-02-29", "1600-02-29"].map(String::from));
                for _ in 0..3000 {
                    samples.push(random_iso_between(&mut r, lo, max));
                }
                for iso in samples {
                    let jd = iso_to_jdn(&iso);
                    if jd < iso_to_jdn(min) || jd > iso_to_jdn(&max[..10]) {
                        continue;
                    }
                    let enc = to(&iso, f.id);
                    assert_eq!(from(&enc, f.id), iso, "{}: {iso} -> {enc}", f.id);
                }
                if min > "0001-01-01" {
                    assert!(to_format(&jdn_to_iso(iso_to_jdn(min) - 1).unwrap(), f.id).is_err());
                }
                if max < "9999-12-31" {
                    assert!(to_format(&jdn_to_iso(iso_to_jdn(max) + 1).unwrap(), f.id).is_err());
                }
            } else {
                let (lo_s, hi_s) = if f.id == "unix32" {
                    (-2_147_483_648, 2_147_483_647)
                } else {
                    (
                        (iso_to_jdn(&min[..10]) - 2_440_588) * 86400,
                        (iso_to_jdn("9999-12-31") - 2_440_588) * 86400 + 86399,
                    )
                };
                for k in 0..3000 {
                    let t = r.int(lo_s, hi_s);
                    let jd = 2_440_588 + t.div_euclid(86400);
                    let sod = t.rem_euclid(86400);
                    let mut iso = format!(
                        "{}T{}:{}:{}",
                        jdn_to_iso(jd).unwrap(),
                        pad(sod / 3600, 2),
                        pad((sod % 3600) / 60, 2),
                        pad(sod % 60, 2)
                    );
                    let mut expected = format!("{iso}Z");
                    if f.id == "vms" && k % 2 == 1 {
                        let frac = pad(r.int(1, 9_999_999), 7);
                        let trimmed = frac.trim_end_matches('0');
                        iso = format!("{iso}.{trimmed}");
                        expected = format!("{iso}{}Z", "0".repeat(7 - trimmed.len()));
                    }
                    iso.push('Z');
                    let enc = to(&iso, f.id);
                    assert_eq!(from(&enc, f.id), expected, "{}: {iso} -> {enc}", f.id);
                }
            }
        }
    }

    #[test]
    fn lossy_formats_forget_the_century() {
        let mut r = Rng(7);
        for f in FORMATS.iter().filter(|f| f.lossy) {
            for _ in 0..2000 {
                let iso = random_iso_between(&mut r, "1900-01-01", "1999-12-31");
                assert_eq!(from(&to(&iso, f.id), f.id), iso, "{}: {iso}", f.id);
            }
            for _ in 0..500 {
                let iso = random_iso_between(&mut r, "0100-01-01", "9999-12-31");
                let enc = to(&iso, f.id);
                let dec = match from_format(&enc, f.id) {
                    Ok(d) => d,
                    Err(e) => {
                        assert!(
                            e.message.contains("does not exist"),
                            "{}: {iso}: {}",
                            f.id,
                            e.message
                        );
                        continue;
                    }
                };
                assert_eq!(&dec[..2], "19", "{}: {iso} -> {dec}", f.id);
                if f.id == "yyddd" {
                    assert_eq!(to(&dec, "yyyyddd")[2..], to(&iso, "yyyyddd")[2..]);
                } else {
                    assert_eq!(dec[2..], iso[2..], "{}: {iso} keeps YY-MM-DD", f.id);
                }
                assert_eq!(to(&dec, f.id), enc, "{}: idempotent", f.id);
            }
            assert_eq!(from(&to("2000-01-01", f.id), f.id), "1900-01-01");
        }
    }

    #[test]
    fn y2k_rollover_goes_back_a_century() {
        let yy = y2k_rollover("1999-12-31", "yymmdd").unwrap();
        assert_eq!(yy.before.encoded.as_deref(), Some("991231"));
        assert_eq!(yy.after.encoded.as_deref(), Some("000101"));
        assert_eq!(yy.after.decoded.as_deref(), Some("1900-01-01"));
        assert_eq!(yy.elapsed_days, Some(-36523));
        assert!(!yy.survived);
        assert_eq!(y2k_rollover("991231", "yymmdd").unwrap(), yy);
        assert_eq!(
            y2k_rollover("0991231C", "comp3")
                .unwrap()
                .after
                .encoded
                .as_deref(),
            Some("0000101C")
        );
        for id in ["yyddd", "mmddyy", "ddmmyy", "comp3"] {
            let rr = y2k_rollover("1999-12-31", id).unwrap();
            assert!(!rr.survived, "{id}");
            assert_eq!(rr.elapsed_days, Some(-36523), "{id}");
        }
        for id in [
            "cyyddd",
            "yyyyddd",
            "excel1900",
            "jdn",
            "julian",
            "roman",
            "ebcdic-zoned",
            "unix32",
            "vms",
        ] {
            let rr = y2k_rollover("1999-12-31", id).unwrap();
            assert!(rr.survived, "{id}: {}", rr.verdict);
            assert_eq!(rr.elapsed_days, Some(1), "{id}");
        }
        assert_eq!(
            y2k_rollover("1999-12-31", "cyyddd")
                .unwrap()
                .after
                .encoded
                .as_deref(),
            Some("100001")
        );
        let fr = y2k_rollover("1999-12-31", "french-republican").unwrap();
        assert!(!fr.survived);
        assert!(fr.verdict.contains("abolished"));
        let u = y2k_rollover("2038-01-18T03:14:08Z", "unix32").unwrap();
        assert!(!u.survived);
        assert!(u.after.error.unwrap().contains("Y2038"));
        assert_eq!(
            yy.verdict,
            "YYMMDD (no Y2K window) rolled over: 991231 -> 000101 decodes as 1900-01-01, i.e. -36523 days elapsed overnight."
        );
    }

    fn sample_doc() -> JsonValue {
        parse_standard_json(
            r#"{"orderId":"PO-4711","createdAt":"2026-11-29T12:30:00Z","lines":[{"sku":"HDMI-GOLD","shipDate":"2026-12-01","qty":2},{"sku":"POWER-CABLE","shipDate":"2000-02-29","note":"not a date: 2026-11-29 inside text"}],"audit":{"approvedOn":"1999-12-31","bogus":"2023-02-30","nested":[["2038-01-20"],null,true,42]}}"#,
        )
        .unwrap()
    }

    #[test]
    fn transcode_and_untranscode_nested_json() {
        let input = sample_doc();
        let snapshot = input.clone();
        let ex = transcode_json(&input, "excel1900").unwrap();
        assert_eq!(input, snapshot, "input not mutated");
        assert_eq!(ex.converted, 5);
        assert_eq!(get(&ex.value, &["createdAt"]), &s("46355"));
        assert_eq!(get(&ex.value, &["lines", "0", "shipDate"]), &s("46357"));
        assert_eq!(get(&ex.value, &["lines", "1", "shipDate"]), &s("36585"));
        assert_eq!(
            get(&ex.value, &["lines", "1", "note"]),
            &s("not a date: 2026-11-29 inside text")
        );
        assert_eq!(get(&ex.value, &["audit", "approvedOn"]), &s("36525"));
        assert_eq!(get(&ex.value, &["audit", "bogus"]), &s("2023-02-30"));
        assert_eq!(
            get(&ex.value, &["audit", "nested"]),
            &JsonValue::Array(vec![
                JsonValue::Array(vec![s("50425")]),
                JsonValue::Null,
                JsonValue::Bool(true),
                JsonValue::Int(42)
            ])
        );
        assert_eq!(get(&ex.value, &["orderId"]), &s("PO-4711"));
        assert_eq!(get(&ex.value, &["lines", "0", "qty"]), &JsonValue::Int(2));
        let t = JsonValue::Object(vec![("t".into(), s("2038-01-19"))]);
        assert_eq!(
            get(&transcode_json(&t, "unix32").unwrap().value, &["t"]),
            &s("2147472000")
        );
        assert_eq!(ex.skipped.len(), 1);
        assert_eq!(ex.skipped[0].0, "$.audit.bogus");

        let back = untranscode_json(&ex.value, "excel1900").unwrap();
        assert_eq!(back.converted, 5);
        assert_eq!(get(&back.value, &["createdAt"]), &s("2026-11-29"));
        assert_eq!(
            get(&back.value, &["lines", "1", "shipDate"]),
            &s("2000-02-29")
        );
        assert_eq!(
            get(&back.value, &["audit", "nested", "0", "0"]),
            &s("2038-01-20")
        );
        assert_eq!(get(&back.value, &["orderId"]), &s("PO-4711"));
        assert_eq!(get(&back.value, &["audit", "bogus"]), &s("2023-02-30"));

        assert_eq!(from("00350", "yyddd"), "1900-12-16");
        let yy = transcode_json(&input, "yymmdd").unwrap();
        assert_eq!(get(&yy.value, &["lines", "1", "shipDate"]), &s("000229"));
        let yy_back = untranscode_json(&yy.value, "yymmdd").unwrap();
        assert_eq!(get(&yy_back.value, &["createdAt"]), &s("1926-11-29"));
        assert_eq!(
            get(&yy_back.value, &["audit", "nested", "0", "0"]),
            &s("1938-01-20")
        );
        assert_eq!(
            get(&yy_back.value, &["lines", "1", "shipDate"]),
            &s("000229")
        );
        assert_eq!(yy_back.skipped.len(), 1);
        assert!(yy_back.skipped[0].2.contains("1900-02-29 does not exist"));

        let ux = transcode_json(&input, "unix32").unwrap();
        assert_eq!(get(&ux.value, &["createdAt"]), &s("1795955400"));
        assert_eq!(
            get(&ux.value, &["audit", "nested", "0", "0"]),
            &s("2038-01-20")
        );
        assert!(ux
            .skipped
            .iter()
            .any(|(p, _, e)| p == "$.audit.nested[0][0]" && e.contains("Y2038")));
        assert_eq!(
            get(
                &untranscode_json(&ux.value, "unix32").unwrap().value,
                &["createdAt"]
            ),
            &s("2026-11-29T12:30:00Z")
        );

        let fr = transcode_json(&input, "french-republican").unwrap();
        assert_eq!(fr.converted, 0);
        assert_eq!(fr.skipped.len(), 6);
        let proto = parse_standard_json(r#"{"__proto__": {"d": "1999-12-31"}}"#).unwrap();
        let p = transcode_json(&proto, "jdn").unwrap();
        assert_eq!(get(&p.value, &["__proto__", "d"]), &s("2451544"));
        assert_eq!(
            transcode_json(&s("1999-12-31"), "roman").unwrap(),
            Transcoded {
                value: s("MCMXCIX-XII-XXXI"),
                converted: 1,
                skipped: vec![]
            }
        );
        assert_eq!(
            untranscode_json(
                &JsonValue::Array(vec![s("MCMXCIX-XII-XXXI"), s("hello")]),
                "roman"
            )
            .unwrap()
            .value,
            JsonValue::Array(vec![s("1999-12-31"), s("hello")])
        );
        // JSON numbers are never decoded (the JS walker only visits strings).
        let n = untranscode_json(&JsonValue::Int(2451545), "jdn").unwrap();
        assert_eq!((n.value, n.converted), (JsonValue::Int(2451545), 0));
        throws_code(
            transcode_json(&JsonValue::Null, "nope"),
            "E-FORMAT-UNKNOWN",
            "",
        );
        throws_code(
            untranscode_json(&JsonValue::Null, "nope"),
            "E-FORMAT-UNKNOWN",
            "",
        );
    }

    // -----------------------------------------------------------------------
    // Robustness: no panics on arbitrary input
    // -----------------------------------------------------------------------

    #[test]
    fn fuzz_never_panics() {
        let alphabet: Vec<char> = "0123456789-+:.TZ ABCDEFMDCLXVIabcdefmdclxvijourenaNULIéôÉ\u{301}\u{302}\u{a0}\u{feff}\u{85}\u{2028}'’`\n\t\u{1100}\u{1161}\u{11a8}\u{212b}\u{344}ẹ🦀"
            .chars()
            .collect();
        let mut r = Rng(0xDEAD);
        let mut seeds: Vec<String> = Vec::new();
        for f in FORMATS {
            seeds.push(f.example.to_string());
        }
        seeds.extend(
            [
                "1999-12-31",
                "2000-01-01T00:00:00.1234567+05:30",
                "jour de la Vertu an I",
                "9999999999999999999",
                "-2147483649",
            ]
            .map(String::from),
        );
        for _ in 0..30000 {
            let mut v: Vec<char> = seeds[r.int(0, seeds.len() as i64 - 1) as usize]
                .chars()
                .collect();
            for _ in 0..r.int(0, 4) {
                let pos = r.int(0, v.len() as i64) as usize;
                let ch = alphabet[r.int(0, alphabet.len() as i64 - 1) as usize];
                match r.int(0, 2) {
                    0 if pos < v.len() => v[pos] = ch,
                    1 if pos < v.len() => {
                        v.remove(pos);
                    }
                    _ => v.insert(pos, ch),
                }
            }
            let v: String = v.into_iter().collect();
            let _ = weekday_for(&v);
            for f in FORMATS {
                let _ = to_format(&v, f.id);
                if let Ok(iso) = from_format(&v, f.id) {
                    assert!(looks_like_iso(&iso), "{}: {v:?} -> {iso}", f.id);
                }
                let _ = matches_format(&v, f.id);
            }
            let _ = y2k_rollover(&v, FORMATS[r.int(0, 17) as usize].id);
        }
        // nfc is idempotent on its own output
        for s0 in [
            "e\u{301}\u{301}",
            "\u{1100}\u{1161}\u{11a8}",
            "a\u{323}\u{302}",
            "\u{212b}",
            "x\u{344}",
        ] {
            let once = nfc(s0);
            assert_eq!(nfc(&once), once);
        }
        assert_eq!(nfc("e\u{301}"), "é");
        assert_eq!(nfc("\u{1100}\u{1161}\u{11a8}"), "\u{ac01}");
        assert_eq!(nfc("a\u{323}\u{302}"), "ậ");
    }
}

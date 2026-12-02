//! **Esoteric Date Formats** (Enterprise Temporal Obfuscation Layer).
//!
//! *"Why use ISO 8601 when you can use a 1970s mainframe ordinal date with the
//! century surgically removed?"*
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

/// Metadata of one supported format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateFormatInfo {
    pub id: &'static str,
    pub name: &'static str,
    /// Encoding of 1999-12-31 (or 1999-12-31T23:59:59Z, or 1799-11-09 = 18 Brumaire an VIII).
    pub example: &'static str,
    pub description: &'static str,
    pub lossy: bool,
    /// Two-digit year without a century window (published as `y2k: "broken"`).
    pub y2k_broken: bool,
    /// Encodes a point in time (`kind: "datetime"`) rather than a calendar day.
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

/// Result of [`y2k_rollover`].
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
            format!("'{src}': month {m:02} does not exist."),
        );
    }
    let dim = days_in_month(y, m, is_gregorian_leap);
    if d < 1 || d > dim {
        let why = if m == 2 && d == 29 {
            format!(" ({y:04} is not a Gregorian leap year)")
        } else {
            String::new()
        };
        return fail(
            "E-DATE-INVALID",
            format!("'{src}': {y:04}-{m:02}-{d:02} does not exist{why}."),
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
    Ok(format!("{y:04}-{m:02}-{d:02}"))
}

fn date_time_to_iso(p: Parts) -> Res<String> {
    let hh = fdiv(p.sec, 3600);
    let mi = fdiv(p.sec % 3600, 60);
    let ss = p.sec % 60;
    let frac = if p.ticks != 0 {
        format!(".{:07}", p.ticks)
    } else {
        String::new()
    };
    Ok(format!(
        "{}T{hh:02}:{mi:02}:{ss:02}{frac}Z",
        jdn_to_iso(p.jdn)?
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

/// Case-, accent-encoding- and apostrophe-insensitive key for month / sansculottide names.
///
/// The only accented letters the calendar uses are `é` and `ô`; a clerk may type them
/// precomposed or as base letter + combining mark (U+0301 acute, U+0302 circumflex),
/// so both spellings fold to the precomposed letter. Unaccented spellings
/// (`Vendemiaire`) are not Republican and stay rejected.
fn fr_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match (out.chars().last(), c) {
            (Some('e'), '\u{301}') => {
                out.pop();
                out.push('é');
            }
            (Some('o'), '\u{302}') => {
                out.pop();
                out.push('ô');
            }
            (_, '\u{2019}' | '`') => out.push('\''),
            _ => out.push(c),
        }
    }
    out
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

/// Parts of `<day> <month> an <year>` or `jour <name> an <year>`; `1er`, `an` and the numeral are case-insensitive.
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
    // `<day> <month> an <year>`: day is `1er` or one or two digits, month runs to the next whitespace.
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
            .find(|&(_, c)| c.is_whitespace())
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
    // `jour <name> an <year>`: the shortest name (no control characters) followed by a numeral.
    if b.len() >= 5 && b[..4].eq_ignore_ascii_case(b"jour") && b[4] == b' ' {
        let body = &t[5..];
        for (i, ch) in body.char_indices() {
            if ch.is_control() {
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
    v.trim().to_string()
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
            format!("'{src}': day {ddd:03} of {y} does not exist{blame}."),
        );
    }
    Ok(j(y, 1, 1) + ddd - 1)
}

fn two_digit_civil(yy: i64, m: i64, d: i64, src: &str) -> Res<i64> {
    let y = 1900 + yy;
    if !(1..=12).contains(&m) {
        return fail(
            "E-DATE-INVALID",
            format!("'{src}': month {m:02} does not exist."),
        );
    }
    if d < 1 || d > days_in_month(y, m, is_gregorian_leap) {
        let blame = if m == 2 && d == 29 {
            format!(
                " ({y} is not a leap year; two-digit year '{yy:02}' was assumed to mean {y}, no Y2K window configured)"
            )
        } else {
            String::new()
        };
        return fail(
            "E-DATE-INVALID",
            format!("'{src}': {y}-{m:02}-{d:02} does not exist{blame}."),
        );
    }
    Ok(j(y, m, d))
}

fn yy2(y: i64) -> String {
    format!("{:02}", y % 100)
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

/// Ordered list of supported formats (the order is the published catalogue order).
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

/// Supported range `(min, max)` of format `id` as ISO strings.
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
            format!("JULIAN {y:04}-{m:02}-{d:02}")
        }
        Codec::Jdn => jdn.to_string(),
        Codec::Mjd => (jdn - JDN_MJD_EPOCH).to_string(),
        Codec::Lilian => (jdn - JDN_LILIAN_DAY0).to_string(),
        Codec::Yyddd => format!("{}{:03}", yy2(y), day_of_year(jdn)),
        Codec::Cyyddd => format!("{}{}{:03}", fdiv(y, 100) - 19, yy2(y), day_of_year(jdn)),
        Codec::Yyyyddd => format!("{y:04}{:03}", day_of_year(jdn)),
        Codec::Yymmdd => format!("{}{m:02}{d:02}", yy2(y)),
        Codec::Mmddyy => format!("{m:02}{d:02}{}", yy2(y)),
        Codec::Ddmmyy => format!("{d:02}{m:02}{}", yy2(y)),
        Codec::Excel1900 => {
            let serial = if jdn < j(1900, 3, 1) {
                jdn - j(1899, 12, 31)
            } else {
                jdn - j(1899, 12, 30)
            };
            serial.to_string()
        }
        Codec::Excel1904 => (jdn - j(1904, 1, 1)).to_string(),
        Codec::Comp3 => format!("0{}{m:02}{d:02}C", yy2(y)),
        Codec::Zoned => {
            let digits = format!("{y:04}{m:02}{d:02}");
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

/// Lexical shape check of a format, applied to the normalised value.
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
/// JSON numbers, is left alone: only strings are ever visited.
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

/// Demonstrate the millennium rollover in format `id` (the endpoint defaults to
/// `"1999-12-31"` and `"yymmdd"`): take `value` (an ISO date/datetime or a value already encoded in `id`),
/// encode it and the following day, decode both back, and report how many days the
/// format thinks elapsed overnight.
///
/// Fails for an unknown format, an undecodable `value`, or a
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
    // Both legs decoded (so both were encoded) whenever `elapsed_days` is known, and a
    // leg that did not decode always carries its error.
    let be = before.encoded.as_deref().unwrap_or_default();
    let ae = after.encoded.as_deref().unwrap_or_default();
    let verdict = match elapsed_days {
        Some(_) if survived => format!("{name} survived: {be} -> {ae} is one day."),
        Some(days) => format!(
            "{name} rolled over: {be} -> {ae} decodes as {}, i.e. {days} days elapsed overnight.",
            after.decoded.as_deref().unwrap_or_default()
        ),
        None => {
            let err = before.error.as_ref().or(after.error.as_ref());
            format!("{name} failed: {}", err.map_or("", String::as_str))
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broken_json::parse_standard_json;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Deterministic SplitMix64 so every run samples the same dates.
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        /// Uniform-ish integer in `lo..=hi`.
        fn int(&mut self, lo: i64, hi: i64) -> i64 {
            lo + (self.next_u64() % (hi - lo + 1) as u64) as i64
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
    // Calendar core and per-format behaviour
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
            assert_eq!(jdn_to_iso(jdn).unwrap(), format!("{y:04}-{m:02}-{d:02}"));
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
        assert_eq!(from("10 Nivo\u{302}se an VIII", fr), "1799-12-31"); // decomposed ô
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
                        "{}T{:02}:{:02}:{:02}",
                        jdn_to_iso(jd).unwrap(),
                        sod / 3600,
                        (sod % 3600) / 60,
                        sod % 60
                    );
                    let mut expected = format!("{iso}Z");
                    if f.id == "vms" && k % 2 == 1 {
                        let frac = format!("{:07}", r.int(1, 9_999_999));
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
        let keyed = parse_standard_json(r#"{"order": {"d": "1999-12-31"}}"#).unwrap();
        let p = transcode_json(&keyed, "jdn").unwrap();
        assert_eq!(get(&p.value, &["order", "d"]), &s("2451544"));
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
        // JSON numbers are never decoded: the walker only visits strings.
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
    // Published reference values and documented examples
    // -----------------------------------------------------------------------

    #[test]
    fn published_anchors() {
        // Julian Day Number: JD 2451545.0 is noon 2000-01-01, so the civil day is JDN 2451545.
        assert_eq!(to("2000-01-01", "jdn"), "2451545");
        assert_eq!(from("2451545", "jdn"), "2000-01-01");
        // Modified Julian Date: MJD = JD - 2400000.5; day 0 = 1858-11-17.
        assert_eq!(to("2000-01-01", "mjd"), "51544");
        assert_eq!(from("51544", "mjd"), "2000-01-01");
        assert_eq!(to("1858-11-17", "mjd"), "0");
        assert_eq!(from("0", "mjd"), "1858-11-17");
        // Lilian day 1 = 1582-10-15, the first day of the Gregorian calendar.
        assert_eq!(to("1582-10-15", "lilian"), "1");
        assert_eq!(from("1", "lilian"), "1582-10-15");
        // The Gregorian reform: 1582-10-15 (Gregorian) follows 1582-10-04 (Julian).
        assert_eq!(to("1582-10-15", "julian"), "JULIAN 1582-10-05");
        assert_eq!(from("JULIAN 1582-10-04", "julian"), "1582-10-14");
        // Excel 1900 date system, including the Lotus 1-2-3 phantom 1900-02-29.
        assert_eq!(to("1900-01-01", "excel1900"), "1");
        assert_eq!(from("1", "excel1900"), "1900-01-01");
        assert_eq!(to("1900-02-28", "excel1900"), "59");
        throws_code(
            from_format("60", "excel1900"),
            "E-EXCEL-PHANTOM",
            "1900-02-29",
        );
        assert_eq!(to("1900-03-01", "excel1900"), "61");
        assert_eq!(from("61", "excel1900"), "1900-03-01");
        assert_eq!(to("2000-01-01", "excel1900"), "36526");
        assert_eq!(from("36526", "excel1900"), "2000-01-01");
        // Excel 1904 date system: serial 0 = 1904-01-01, 1462 days below the 1900 system.
        assert_eq!(to("1904-01-01", "excel1904"), "0");
        assert_eq!(from("0", "excel1904"), "1904-01-01");
        assert_eq!(to("2000-01-01", "excel1904"), (36526 - 1462).to_string());
        // Signed 32-bit time_t limits.
        assert_eq!(to("1970-01-01T00:00:00Z", "unix32"), "0");
        assert_eq!(to("2038-01-19T03:14:07Z", "unix32"), i32::MAX.to_string());
        assert_eq!(
            from(&i32::MAX.to_string(), "unix32"),
            "2038-01-19T03:14:07Z"
        );
        assert_eq!(to("1901-12-13T20:45:52Z", "unix32"), i32::MIN.to_string());
        assert_eq!(
            from(&i32::MIN.to_string(), "unix32"),
            "1901-12-13T20:45:52Z"
        );
        // OpenVMS: tick 0 is 17-NOV-1858 00:00:00.00; Unix epoch = 40587 days later.
        assert_eq!(from("0", "vms"), "1858-11-17T00:00:00Z");
        assert_eq!(to("1970-01-01", "vms"), "35067168000000000");
        // French Republican: the coup of 18 Brumaire an VIII was 1799-11-09.
        assert_eq!(to("1799-11-09", "french-republican"), "18 Brumaire an VIII");
        assert_eq!(
            from("18 Brumaire an VIII", "french-republican"),
            "1799-11-09"
        );
        assert_eq!(
            from("1 Vendémiaire an I", "french-republican"),
            "1792-09-22"
        );
    }

    #[test]
    fn documented_examples_round_trip() {
        for f in FORMATS {
            let iso = if f.datetime {
                "1999-12-31T23:59:59Z"
            } else if f.id == "french-republican" {
                "1799-11-09"
            } else {
                "1999-12-31"
            };
            assert_eq!(to(iso, f.id), f.example, "{} encode", f.id);
            assert_eq!(from(f.example, f.id), iso, "{} decode", f.id);
            assert!(matches_format(f.example, f.id).unwrap(), "{}", f.id);
        }
    }

    #[test]
    fn range_edges_per_format() {
        for f in FORMATS {
            let (min, max) = format_range(f.id).unwrap();
            for edge in [min, max] {
                let enc = to(edge, f.id);
                if !f.lossy {
                    assert_eq!(from(&enc, f.id), edge, "{} edge {edge}", f.id);
                }
            }
            let (below, above) = if f.datetime {
                let p = parse_iso(min).unwrap();
                let q = parse_iso(max).unwrap();
                let shift = |p: Parts, by: i64| {
                    let t = p.sec + by;
                    date_time_to_iso(Parts {
                        jdn: p.jdn + t.div_euclid(86400),
                        sec: t.rem_euclid(86400),
                        ticks: 0,
                    })
                };
                (shift(p, -1).ok(), shift(q, 1).ok())
            } else {
                let lo = parse_iso(min).unwrap().jdn - 1;
                let hi = parse_iso(max).unwrap().jdn + 1;
                (jdn_to_iso(lo).ok(), jdn_to_iso(hi).ok())
            };
            for outside in [below, above].into_iter().flatten() {
                let e = to_format(&outside, f.id).unwrap_err();
                let want = if f.id == "unix32" {
                    "E-Y2038"
                } else {
                    "E-DATE-RANGE"
                };
                assert_eq!(e.code, want, "{} {outside}: {}", f.id, e.message);
            }
        }
        // Decode-side edges: values that are lexically fine but leave 0001..9999.
        for (v, id) in [
            ("1721425", "jdn"),
            ("5373485", "jdn"),
            ("-678576", "mjd"),
            ("3074325", "lilian"),
            ("2958466", "excel1900"),
            ("2957004", "excel1904"),
        ] {
            throws_code(from_format(v, id), "E-DATE-RANGE", "0001-01-01..9999-12-31");
        }
        assert_eq!(from("1721426", "jdn"), "0001-01-01");
        assert_eq!(from("5373484", "jdn"), "9999-12-31");
        assert_eq!(from("3074324", "lilian"), "9999-12-31");
        assert_eq!(from("2957003", "excel1904"), "9999-12-31");
        let vms_max: u64 = 2_973_484 * 864_000_000_000 - 1;
        assert_eq!(
            from(&vms_max.to_string(), "vms"),
            "9999-12-31T23:59:59.9999999Z"
        );
        throws_code(
            from_format(&(vms_max + 1).to_string(), "vms"),
            "E-DATE-RANGE",
            "31-JUL-31086",
        );
    }

    #[test]
    fn french_month_spellings() {
        let fr = "french-republican";
        for v in [
            "1 VENDÉMIAIRE an I",
            "1 VENDE\u{301}MIAIRE an I",
            "1 vende\u{301}miaire AN i",
            "1er Vendémiaire an I",
            " \t1 Vendémiaire an I \u{3000}",
            "\u{85}1 Vendémiaire an I\n",
        ] {
            assert_eq!(from(v, fr), "1792-09-22", "{v:?}");
        }
        assert_eq!(from("10 NIVO\u{302}SE an VIII", fr), "1799-12-31");
        assert_eq!(from("jour du Ge\u{301}nie an II", fr), "1794-09-18");
        assert_eq!(from("jour de l’Opinion an II", fr), "1794-09-20");
        assert_eq!(from("jour de l`opinion an ii", fr), "1794-09-20");
        // Unaccented spellings are not Republican; a BOM is not whitespace.
        throws_code(
            from_format("1 Vendemiaire an I", fr),
            "E-FORMAT",
            "'Vendemiaire'",
        );
        throws_code(
            from_format("\u{feff}1 Vendémiaire an I", fr),
            "E-FORMAT",
            "not a valid French Republican calendar value",
        );
        // A mark on the wrong letter is echoed exactly as typed.
        throws_code(
            from_format("1 Nive\u{302}se an II", fr),
            "E-FORMAT",
            "'Nive\u{302}se' is not a Republican month",
        );
        // A date is one line of text.
        throws_code(
            from_format("jour de la\nVertu an I", fr),
            "E-FORMAT",
            "not a valid French Republican calendar value",
        );
        assert!(!matches_format("1 Vendémiaire  an I", fr).unwrap());
    }

    // -----------------------------------------------------------------------
    // Every error path
    // -----------------------------------------------------------------------

    #[test]
    fn every_error_path() {
        let fr = "french-republican";
        // ISO input
        throws_code(to_format("0000-01-01", "jdn"), "E-DATE-RANGE", "year 0000");
        throws_code(to_format("1999-13-01", "jdn"), "E-DATE-INVALID", "month 13");
        throws_code(
            to_format("2023-02-29", "jdn"),
            "E-DATE-INVALID",
            "2023-02-29 does not exist (2023 is not a Gregorian leap year).",
        );
        throws_code(
            to_format("2023-04-31", "jdn"),
            "E-DATE-INVALID",
            "2023-04-31 does not exist.",
        );
        throws_code(
            to_format("31/12/1999", "jdn"),
            "E-DATE-INVALID",
            "is not ISO 8601",
        );
        throws_code(
            to_format(" 1999-12-31", "jdn"),
            "E-DATE-INVALID",
            "is not ISO 8601",
        );
        throws_code(
            to_format("1999-12-31T24:00:00Z", "jdn"),
            "E-DATE-INVALID",
            "time of day out of range",
        );
        throws_code(
            to_format("1999-12-31T23:59:60Z", "jdn"),
            "E-DATE-INVALID",
            "leap seconds",
        );
        throws_code(
            to_format("1999-12-31T23:59:59+24:00", "jdn"),
            "E-DATE-INVALID",
            "UTC offset out of range",
        );
        throws_code(
            to_format("9999-12-31T23:00:00-02:00", "jdn"),
            "E-DATE-RANGE",
            "once normalised to UTC",
        );
        throws_code(
            to_format("0001-01-01T00:00:00+01:00", "jdn"),
            "E-DATE-RANGE",
            "once normalised to UTC",
        );
        throws_code(weekday_for("1999-02-30"), "E-DATE-INVALID", "");
        throws_code(jdn_to_iso(0), "E-DATE-RANGE", "JDN 0 is outside");
        throws_code(
            y2k_rollover("9999-12-31", "jdn"),
            "E-DATE-RANGE",
            "JDN 5373485",
        );
        // Unknown format, from every entry point
        let unknown = "Unknown esoteric date format 'iso8601'. Supported: julian, jdn,";
        throws_code(
            to_format("2000-01-01", "iso8601"),
            "E-FORMAT-UNKNOWN",
            unknown,
        );
        throws_code(from_format("1", "iso8601"), "E-FORMAT-UNKNOWN", unknown);
        throws_code(matches_format("1", "iso8601"), "E-FORMAT-UNKNOWN", unknown);
        throws_code(
            y2k_rollover("1999-12-31", "iso8601"),
            "E-FORMAT-UNKNOWN",
            unknown,
        );
        throws_code(
            transcode_json(&JsonValue::Null, "iso8601"),
            "E-FORMAT-UNKNOWN",
            unknown,
        );
        throws_code(
            untranscode_json(&JsonValue::Null, "iso8601"),
            "E-FORMAT-UNKNOWN",
            unknown,
        );
        // Lexical shape
        throws_code(
            from_format("2451544.5", "jdn"),
            "E-FORMAT",
            "'2451544.5' is not a valid Julian Day Number value (example: 2451544).",
        );
        throws_code(
            y2k_rollover("yesterday", "yymmdd"),
            "E-FORMAT",
            "'yesterday'",
        );
        // Encode-side range messages, one per bounded format
        for (iso, id, needle) in [
            ("1582-10-14", "lilian", "rejected by CEEDAYS"),
            ("1899-12-31", "cyyddd", "single century digit"),
            ("2900-01-01", "cyyddd", "single century digit"),
            ("1899-12-31", "excel1900", "'########'"),
            ("1903-12-31", "excel1904", "negative serials"),
            ("1858-11-16T23:59:59Z", "vms", "delta time"),
            ("4000-01-01", "roman", "vinculum"),
            ("1792-09-21", fr, "ancien régime"),
            ("1806-01-01", fr, "abolished on 1806-01-01"),
        ] {
            throws_code(to_format(iso, id), "E-DATE-RANGE", needle);
        }
        // time_t, both directions, both ways
        throws_code(
            to_format("2038-01-19T03:14:08Z", "unix32"),
            "E-Y2038",
            "overflows a signed 32-bit time_t",
        );
        throws_code(
            to_format("1901-12-13T20:45:51Z", "unix32"),
            "E-Y2038",
            "Y1901",
        );
        throws_code(from_format("2147483648", "unix32"), "E-Y2038", "overflows");
        throws_code(
            from_format("-2147483649", "unix32"),
            "E-Y2038",
            "underflows",
        );
        // Julian calendar
        throws_code(
            from_format("JULIAN 0000-01-01", "julian"),
            "E-DATE-RANGE",
            "Julian year 0000",
        );
        throws_code(
            from_format("JULIAN 1999-02-29", "julian"),
            "E-DATE-INVALID",
            "does not exist in the Julian calendar",
        );
        // Ordinal dates
        throws_code(
            from_format("00366", "yyddd"),
            "E-DATE-INVALID",
            "day 366 of 1900 does not exist (1900 is not a leap year; the two-digit year was assumed to mean 1900 because Y2K remediation was descoped).",
        );
        throws_code(
            from_format("2023000", "yyyyddd"),
            "E-DATE-INVALID",
            "day 000 of 2023 does not exist.",
        );
        throws_code(
            from_format("0000001", "yyyyddd"),
            "E-DATE-RANGE",
            "year 0000",
        );
        throws_code(from_format("100367", "cyyddd"), "E-DATE-INVALID", "day 367");
        // Two-digit civil dates
        throws_code(
            from_format("131299", "mmddyy"),
            "E-DATE-INVALID",
            "month 13",
        );
        throws_code(
            from_format("000229", "yymmdd"),
            "E-DATE-INVALID",
            "1900-02-29 does not exist (1900 is not a leap year; two-digit year '00' was assumed to mean 1900, no Y2K window configured).",
        );
        throws_code(
            from_format("310499", "ddmmyy"),
            "E-DATE-INVALID",
            "1999-04-31 does not exist.",
        );
        // Packed and zoned decimal signs
        for sign in ['D', 'B'] {
            throws_code(
                from_format(&format!("0991231{sign}"), "comp3"),
                "E-COMP3-SIGN",
                "negative packed decimal",
            );
            throws_code(
                from_format(&format!("F1F9F9F9F1F2F3{sign}1"), "ebcdic-zoned"),
                "E-ZONED-SIGN",
                "negative zoned decimal",
            );
        }
        throws_code(from_format("09912319", "comp3"), "E-COMP3-SIGN", "S0C7");
        throws_code(
            from_format("F1F9F9F9F1F2F391", "ebcdic-zoned"),
            "E-ZONED-SIGN",
            "S0C7",
        );
        for sign in ['A', 'C', 'E', 'F', 'c'] {
            assert_eq!(from(&format!("0991231{sign}"), "comp3"), "1999-12-31");
            assert_eq!(
                from(&format!("F1F9F9F9F1F2F3{sign}1"), "ebcdic-zoned"),
                "1999-12-31"
            );
        }
        throws_code(
            from_format("F0F0F0F0F0F1F0C1", "ebcdic-zoned"),
            "E-DATE-RANGE",
            "year 0000",
        );
        throws_code(
            from_format("F1F9F9F9F0F0F3C1", "ebcdic-zoned"),
            "E-DATE-INVALID",
            "month 00",
        );
        // Excel, VMS
        throws_code(from_format("0", "excel1900"), "E-FORMAT", "Excel 1900");
        throws_code(from_format("-5", "vms"), "E-FORMAT", "OpenVMS");
        // Roman numerals
        throws_code(to_roman(0), "E-ROMAN-RANGE", "MMMCMXCIX (3999)");
        throws_code(to_roman(4000), "E-ROMAN-RANGE", "vinculum");
        throws_code(from_roman(""), "E-ROMAN-INVALID", "is not a Roman numeral");
        throws_code(
            from_roman("mcm"),
            "E-ROMAN-INVALID",
            "is not a Roman numeral",
        );
        throws_code(from_roman("IIII"), "E-ROMAN-INVALID", "IIII or IC");
        throws_code(from_roman("MMMM"), "E-ROMAN-INVALID", "canonical");
        throws_code(
            from_format("MCM-II-XXIX", "roman"),
            "E-DATE-INVALID",
            "1900-02-29",
        );
        throws_code(
            from_format("MCMXCIX-XIII-I", "roman"),
            "E-DATE-INVALID",
            "month 13",
        );
        // French Republican calendar
        throws_code(
            from_format("jour de la Fête an I", fr),
            "E-FORMAT",
            "'jour de la Fête' is not one of the sansculottides.",
        );
        throws_code(
            from_format("jour de la Révolution an II", fr),
            "E-DATE-INVALID",
            "only exists in sextile years (III, VII, XI); an II is not sextile.",
        );
        throws_code(
            from_format("1 Smarch an II", fr),
            "E-FORMAT",
            "'Smarch' is not a Republican month.",
        );
        throws_code(
            from_format("31 Nivôse an II", fr),
            "E-DATE-INVALID",
            "exactly 30 days; 31 Nivôse does not exist.",
        );
        throws_code(
            from_format("0 Nivôse an II", fr),
            "E-DATE-INVALID",
            "30 days",
        );
        throws_code(
            from_format("1 Vendémiaire an IIII", fr),
            "E-ROMAN-INVALID",
            "",
        );
        throws_code(
            from_format("11 Nivôse an XIV", fr),
            "E-FRENCH-RANGE",
            "'11 Nivôse an XIV' is after 10 Nivôse an XIV (1805-12-31)",
        );
        throws_code(
            from_format("1 Floréal an MMMCMXCIX", fr),
            "E-FRENCH-RANGE",
            "",
        );
        // The rollover report carries leg errors instead of failing.
        let r = y2k_rollover("1805-12-31", fr).unwrap();
        assert_eq!(r.after.encoded, None);
        assert!(!r.survived);
        assert_eq!(
            r.verdict,
            format!(
                "French Republican calendar failed: {}",
                r.after.error.unwrap()
            )
        );
    }

    // -----------------------------------------------------------------------
    // Robustness: no panics on arbitrary input
    // -----------------------------------------------------------------------

    fn exercise(v: &str, r: &mut Rng) {
        let _ = weekday_for(v);
        for f in FORMATS {
            let _ = to_format(v, f.id);
            let matched = matches_format(v, f.id).unwrap();
            match from_format(v, f.id) {
                Ok(iso) => {
                    assert!(matched, "{}: {v:?} decoded without matching", f.id);
                    assert!(looks_like_iso(&iso), "{}: {v:?} -> {iso}", f.id);
                    if !f.lossy {
                        let back = to(&iso, f.id);
                        assert_eq!(from(&back, f.id), iso, "{}: {v:?}", f.id);
                    }
                }
                Err(e) => assert!(!e.message.is_empty()),
            }
        }
        let _ = y2k_rollover(v, FORMATS[r.int(0, FORMATS.len() as i64 - 1) as usize].id);
    }

    #[test]
    fn fuzz_never_panics() {
        let alphabet: Vec<char> = "0123456789-+:.TZ ABCDEFMDCLXVIabcdefmdclxvijourenaNULIéôÉ\u{301}\u{302}\u{a0}\u{feff}\u{85}\u{2028}'’`\n\t\u{1100}\u{212b}ẹ🦀\u{0}"
            .chars()
            .collect();
        let mut r = Rng(0xDEAD);
        let mut seeds: Vec<String> = FORMATS.iter().map(|f| f.example.to_string()).collect();
        seeds.extend(
            [
                "1999-12-31",
                "2000-01-01T00:00:00.1234567+05:30",
                "jour de la Vertu an I",
                "1er Nivo\u{302}se an VIII",
                "9999999999999999999",
                "18446744073709551616",
                "-2147483649",
                "-99999999999999999999999999999999",
                "",
            ]
            .map(String::from),
        );
        for _ in 0..4000 {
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
            exercise(&v, &mut r);
        }
        for _ in 0..1000 {
            let len = r.int(0, 24) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| r.int(0, 255) as u8).collect();
            exercise(&String::from_utf8_lossy(&bytes), &mut r);
            let digits: String = (0..r.int(1, 40))
                .map(|_| char::from(b'0' + r.int(0, 9) as u8))
                .collect();
            exercise(&digits, &mut r);
            exercise(&format!("-{digits}"), &mut r);
        }
    }
}

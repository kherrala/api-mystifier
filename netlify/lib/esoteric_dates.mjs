// ============================================================================
// API MYSTIFIER — Esoteric Date Formats (Enterprise Temporal Obfuscation Layer)
// ============================================================================
//
// "Why use ISO 8601 when you can use a 1970s mainframe ordinal date with the
//  century surgically removed?"
//
// Zero dependencies. All calendar math is done on integer Julian Day Numbers
// (JDN) with floor division; `Date` is never used for calendar arithmetic.
//
// ISO profile accepted / produced by this module:
//   * date      : YYYY-MM-DD             (proleptic Gregorian, years 0001–9999)
//   * datetime  : YYYY-MM-DDTHH:MM:SS[.fffffff]Z on output; on input any
//                 YYYY-MM-DDTHH:MM:SS[.f{1,9}](Z|±HH:MM) is accepted and
//                 normalised to UTC. Leap seconds (SS=60) are rejected.
//
// Date-only formats silently drop the time of day of a datetime input (it is
// converted to UTC first). Datetime formats (`unix32`, `vms`) accept a plain
// date as midnight UTC and always return a datetime.
//
// `y2k: "broken"` means the format stores a two-digit year and the century is
// lost (always decoded as 19xx); those formats are also `lossy: true`. Range
// limits (Roman numerals stop at 3999, the Republic was abolished in 1805,
// time_t overflows in 2038 ...) are reported via `range`, not `y2k`.
// ============================================================================

export class EsotericDateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "EsotericDateError";
    this.code = code;
  }
}

const fail = (code, msg) => {
  throw new EsotericDateError(code, msg);
};

// ---------------------------------------------------------------------------
// Integer helpers
// ---------------------------------------------------------------------------

const fdiv = (a, b) => Math.floor(a / b);
const mod = (a, b) => ((a % b) + b) % b;
const pad = (n, w) => String(n).padStart(w, "0");

// ---------------------------------------------------------------------------
// Calendar core: Gregorian / Julian <-> JDN
// (Fliegel & Van Flandern style, valid for all years > -4800)
// ---------------------------------------------------------------------------

export const isGregorianLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
export const isJulianLeap = (y) => mod(y, 4) === 0;

const MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const daysInMonth = (y, m, leapFn) => (m === 2 && leapFn(y) ? 29 : MONTH_DAYS[m - 1]);

export function gregorianToJdn(y, m, d) {
  const a = fdiv(14 - m, 12);
  const yy = y + 4800 - a;
  const mm = m + 12 * a - 3;
  return d + fdiv(153 * mm + 2, 5) + 365 * yy + fdiv(yy, 4) - fdiv(yy, 100) + fdiv(yy, 400) - 32045;
}

export function jdnToGregorian(jdn) {
  const a = jdn + 32044;
  const b = fdiv(4 * a + 3, 146097);
  const c = a - fdiv(146097 * b, 4);
  const d = fdiv(4 * c + 3, 1461);
  const e = c - fdiv(1461 * d, 4);
  const m = fdiv(5 * e + 2, 153);
  return [100 * b + d - 4800 + fdiv(m, 10), m + 3 - 12 * fdiv(m, 10), e - fdiv(153 * m + 2, 5) + 1];
}

export function julianToJdn(y, m, d) {
  const a = fdiv(14 - m, 12);
  const yy = y + 4800 - a;
  const mm = m + 12 * a - 3;
  return d + fdiv(153 * mm + 2, 5) + 365 * yy + fdiv(yy, 4) - 32083;
}

export function jdnToJulian(jdn) {
  const c = jdn + 32082;
  const d = fdiv(4 * c + 3, 1461);
  const e = c - fdiv(1461 * d, 4);
  const m = fdiv(5 * e + 2, 153);
  return [d - 4800 + fdiv(m, 10), m + 3 - 12 * fdiv(m, 10), e - fdiv(153 * m + 2, 5) + 1];
}

const J = (y, m, d) => gregorianToJdn(y, m, d);
const JDN_ISO_MIN = J(1, 1, 1); // 1721426
const JDN_ISO_MAX = J(9999, 12, 31); // 5373484
const JDN_UNIX_EPOCH = J(1970, 1, 1); // 2440588
const JDN_MJD_EPOCH = J(1858, 11, 17); // 2400001
const JDN_LILIAN_DAY0 = J(1582, 10, 14); // Lilian day 1 = 1582-10-15

// ---------------------------------------------------------------------------
// ISO 8601 parsing / formatting (the boring end of the pipe)
// ---------------------------------------------------------------------------

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

export const looksLikeIso = (s) => typeof s === "string" && (ISO_DATE_RE.test(s) || ISO_DATETIME_RE.test(s));

function checkGregorian(y, m, d, src) {
  if (y < 1) fail("E-DATE-RANGE", `'${src}': year 0000 is not supported (ISO profile is 0001-01-01..9999-12-31).`);
  if (m < 1 || m > 12) fail("E-DATE-INVALID", `'${src}': month ${pad(m, 2)} does not exist.`);
  const dim = daysInMonth(y, m, isGregorianLeap);
  if (d < 1 || d > dim) {
    const why = m === 2 && d === 29 ? ` (${pad(y, 4)} is not a Gregorian leap year)` : "";
    fail("E-DATE-INVALID", `'${src}': ${pad(y, 4)}-${pad(m, 2)}-${pad(d, 2)} does not exist${why}.`);
  }
}

/** Parse an ISO date or datetime into { jdn, sec, ticks, hasTime } (UTC; ticks = 100 ns units). */
export function parseIso(s) {
  if (typeof s !== "string") fail("E-DATE-INVALID", `Expected an ISO 8601 string, got ${typeof s}.`);
  let m = ISO_DATE_RE.exec(s);
  if (m) {
    const [y, mo, d] = [+m[1], +m[2], +m[3]];
    checkGregorian(y, mo, d, s);
    return { jdn: J(y, mo, d), sec: 0, ticks: 0, hasTime: false };
  }
  m = ISO_DATETIME_RE.exec(s);
  if (!m) fail("E-DATE-INVALID", `'${s}' is not ISO 8601 (expected YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ).`);
  const [y, mo, d, hh, mi, ss] = [+m[1], +m[2], +m[3], +m[4], +m[5], +m[6]];
  checkGregorian(y, mo, d, s);
  if (hh > 23 || mi > 59) fail("E-DATE-INVALID", `'${s}': time of day out of range.`);
  if (ss > 59) fail("E-DATE-INVALID", `'${s}': leap seconds are not supported by Enterprise Time (TM).`);
  // Fraction: keep 7 digits (100 ns), truncate beyond.
  const ticks = m[7] ? Number(m[7].padEnd(7, "0").slice(0, 7)) : 0;
  let offset = 0;
  if (m[8] !== "Z") {
    const sign = m[8][0] === "-" ? -1 : 1;
    const oh = +m[8].slice(1, 3);
    const om = +m[8].slice(4, 6);
    if (oh > 23 || om > 59) fail("E-DATE-INVALID", `'${s}': UTC offset out of range.`);
    offset = sign * (oh * 3600 + om * 60);
  }
  let total = hh * 3600 + mi * 60 + ss - offset; // seconds relative to local midnight, in UTC
  const jdn = J(y, mo, d) + fdiv(total, 86400);
  total = mod(total, 86400);
  if (jdn < JDN_ISO_MIN || jdn > JDN_ISO_MAX) fail("E-DATE-RANGE", `'${s}' falls outside 0001-01-01..9999-12-31 once normalised to UTC.`);
  return { jdn, sec: total, ticks, hasTime: true };
}

/** JDN -> 'YYYY-MM-DD' (Gregorian). Throws if outside 0001..9999. */
export function jdnToIso(jdn) {
  if (!Number.isSafeInteger(jdn) || jdn < JDN_ISO_MIN || jdn > JDN_ISO_MAX) {
    fail("E-DATE-RANGE", `JDN ${jdn} is outside the supported ISO range 0001-01-01..9999-12-31.`);
  }
  const [y, m, d] = jdnToGregorian(jdn);
  return `${pad(y, 4)}-${pad(m, 2)}-${pad(d, 2)}`;
}

function dateTimeToIso({ jdn, sec, ticks }) {
  const hh = fdiv(sec, 3600);
  const mi = fdiv(sec % 3600, 60);
  const ss = sec % 60;
  const frac = ticks ? `.${pad(ticks, 7)}` : "";
  return `${jdnToIso(jdn)}T${pad(hh, 2)}:${pad(mi, 2)}:${pad(ss, 2)}${frac}Z`;
}

// ---------------------------------------------------------------------------
// Conway's Doomsday algorithm (Gregorian)
// ---------------------------------------------------------------------------

const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/** Weekday name of an ISO date (or datetime, UTC) via Conway's Doomsday rule. */
export function weekdayFor(iso) {
  const { jdn } = parseIso(iso);
  const [y, m, d] = jdnToGregorian(jdn);
  const century = fdiv(y, 100);
  const yy = y % 100;
  const anchor = mod(5 * mod(century, 4) + 2, 7); // 1900 -> Wednesday, 2000 -> Tuesday
  const doomsday = mod(anchor + fdiv(yy, 12) + (yy % 12) + fdiv(yy % 12, 4), 7);
  const leap = isGregorianLeap(y);
  // Memorable doomsdays: 1/3 (1/4 leap), 2/28 (2/29 leap), 3/14, 4/4, 5/9, 6/6, 7/11, 8/8, 9/5, 10/10, 11/7, 12/12
  const ref = [leap ? 4 : 3, leap ? 29 : 28, 14, 4, 9, 6, 11, 8, 5, 10, 7, 12][m - 1];
  return WEEKDAYS[mod(doomsday + d - ref, 7)];
}

// ---------------------------------------------------------------------------
// Roman numerals (canonical subtractive form, 1..3999)
// ---------------------------------------------------------------------------

const ROMAN = [
  [1000, "M"], [900, "CM"], [500, "D"], [400, "CD"], [100, "C"], [90, "XC"],
  [50, "L"], [40, "XL"], [10, "X"], [9, "IX"], [5, "V"], [4, "IV"], [1, "I"],
];

export function toRoman(n) {
  if (!Number.isInteger(n) || n < 1 || n > 3999) {
    fail("E-ROMAN-RANGE", `${n} has no Roman numeral: MMMCMXCIX (3999) is the limit; 4000 needs a vinculum, which is not in EBCDIC.`);
  }
  let out = "";
  for (const [v, s] of ROMAN) while (n >= v) { out += s; n -= v; }
  return out;
}

export function fromRoman(s) {
  if (typeof s !== "string" || !/^[MDCLXVI]+$/.test(s)) fail("E-ROMAN-INVALID", `'${s}' is not a Roman numeral.`);
  let n = 0;
  let i = 0;
  for (const [v, sym] of ROMAN) while (s.startsWith(sym, i)) { n += v; i += sym.length; }
  if (i !== s.length || n < 1 || n > 3999 || toRoman(n) !== s) {
    fail("E-ROMAN-INVALID", `'${s}' is not a canonical Roman numeral (the Senate rejects creative numerals like IIII or IC).`);
  }
  return n;
}

// ---------------------------------------------------------------------------
// French Republican calendar
// ---------------------------------------------------------------------------
//
// Leap ("sextile") rule: the years actually observed by the Republic, i.e. the
// equinox-determined sextiles an III, VII and XI. Within the supported range
// this is exactly "an N is sextile iff N mod 4 == 3". Romme's proposed rule
// (N divisible by 4) was never enacted and would put 18 Brumaire an VIII one
// day off the coup of 1799-11-09, so it is deliberately NOT used.
// Supported range: 1 Vendémiaire an I (1792-09-22) .. 10 Nivôse an XIV
// (1805-12-31); Napoleon restored the Gregorian calendar on 1806-01-01.

const FR_EPOCH = J(1792, 9, 22);
const FR_LAST = J(1805, 12, 31);
const FR_MONTHS = [
  "Vendémiaire", "Brumaire", "Frimaire", "Nivôse", "Pluviôse", "Ventôse",
  "Germinal", "Floréal", "Prairial", "Messidor", "Thermidor", "Fructidor",
];
const FR_SANSCULOTTIDES = [
  "jour de la Vertu", "jour du Génie", "jour du Travail",
  "jour de l'Opinion", "jour des Récompenses", "jour de la Révolution",
];
const frSextile = (n) => n % 4 === 3;
const frYearStart = (n) => FR_EPOCH + 365 * (n - 1) + fdiv(n, 4);
const frFold = (s) => s.normalize("NFC").toLocaleLowerCase("fr").replace(/[’`]/g, "'");

function frRangeCheck(jdn, src) {
  if (jdn < FR_EPOCH) {
    fail("E-FRENCH-RANGE", `${src} predates 1 Vendémiaire an I (1792-09-22): the ancien régime is not a supported calendar.`);
  }
  if (jdn > FR_LAST) {
    fail("E-FRENCH-RANGE", `${src} is after 10 Nivôse an XIV (1805-12-31): the Republican calendar was abolished on 1806-01-01.`);
  }
}

function frEncode(jdn) {
  frRangeCheck(jdn, jdnToIso(jdn));
  let n = fdiv(jdn - FR_EPOCH, 365);
  while (frYearStart(n + 1) <= jdn) n++;
  while (frYearStart(n) > jdn) n--;
  const doy = jdn - frYearStart(n); // 0-based
  const month = fdiv(doy, 30);
  if (month === 12) return `${FR_SANSCULOTTIDES[doy - 360]} an ${toRoman(n)}`;
  return `${(doy % 30) + 1} ${FR_MONTHS[month]} an ${toRoman(n)}`;
}

const FR_RE = /^(?:(1er|\d{1,2}) (\S+)|(jour .+?)) an ([MDCLXVI]+)$/iu;

function frDecode(value) {
  const m = FR_RE.exec(value.normalize("NFC").trim());
  if (!m) fail("E-FORMAT", `'${value}' is not a French Republican date (expected e.g. '10 Nivôse an VIII').`);
  const year = fromRoman(m[4].toUpperCase());
  let doy;
  if (m[3]) {
    const idx = FR_SANSCULOTTIDES.findIndex((n) => frFold(n) === frFold(m[3]));
    if (idx < 0) fail("E-FORMAT", `'${m[3]}' is not one of the sansculottides.`);
    if (idx === 5 && !frSextile(year)) {
      fail("E-DATE-INVALID", `jour de la Révolution only exists in sextile years (III, VII, XI); an ${m[4]} is not sextile.`);
    }
    doy = 360 + idx;
  } else {
    const day = m[1].toLowerCase() === "1er" ? 1 : +m[1];
    const month = FR_MONTHS.findIndex((n) => frFold(n) === frFold(m[2]));
    if (month < 0) fail("E-FORMAT", `'${m[2]}' is not a Republican month.`);
    if (day < 1 || day > 30) fail("E-DATE-INVALID", `Republican months have exactly 30 days; ${day} ${FR_MONTHS[month]} does not exist.`);
    doy = month * 30 + day - 1;
  }
  const jdn = frYearStart(year) + doy;
  frRangeCheck(jdn, `'${value}'`);
  return jdn;
}

// ---------------------------------------------------------------------------
// Codec helpers
// ---------------------------------------------------------------------------

const dayOfYear = (jdn) => jdn - J(jdnToGregorian(jdn)[0], 1, 1) + 1;

function ordinalToJdn(y, ddd, src, twoDigit) {
  const len = isGregorianLeap(y) ? 366 : 365;
  if (ddd < 1 || ddd > len) {
    const blame = twoDigit && ddd === 366
      ? ` (${y} is not a leap year; the two-digit year was assumed to mean ${y} because Y2K remediation was descoped)`
      : "";
    fail("E-DATE-INVALID", `'${src}': day ${pad(ddd, 3)} of ${y} does not exist${blame}.`);
  }
  return J(y, 1, 1) + ddd - 1;
}

function twoDigitCivil(yy, m, d, src) {
  const y = 1900 + yy;
  if (m < 1 || m > 12) fail("E-DATE-INVALID", `'${src}': month ${pad(m, 2)} does not exist.`);
  if (d < 1 || d > daysInMonth(y, m, isGregorianLeap)) {
    const blame = m === 2 && d === 29
      ? ` (${y} is not a leap year; two-digit year '${pad(yy, 2)}' was assumed to mean ${y}, no Y2K window configured)`
      : "";
    fail("E-DATE-INVALID", `'${src}': ${y}-${pad(m, 2)}-${pad(d, 2)} does not exist${blame}.`);
  }
  return J(y, m, d);
}

const ymd = (jdn) => jdnToGregorian(jdn);
const yy2 = (y) => pad(y % 100, 2);

const UNIX32_MAX = 2147483647;
const UNIX32_MIN = -2147483648;
const VMS_TICKS_PER_DAY = 864000000000n;

function unixFromParts({ jdn, sec }) {
  return (jdn - JDN_UNIX_EPOCH) * 86400 + sec;
}

function unix32Check(t, src) {
  if (t > UNIX32_MAX) {
    fail("E-Y2038", `Y2038: ${src} is ${t} seconds after the epoch, which overflows a signed 32-bit time_t (max 2147483647 = 2038-01-19T03:14:07Z).`);
  }
  if (t < UNIX32_MIN) {
    fail("E-Y2038", `Y1901: ${src} is ${t} seconds from the epoch, which underflows a signed 32-bit time_t (min -2147483648 = 1901-12-13T20:45:52Z).`);
  }
}

// ---------------------------------------------------------------------------
// Codec table
// ---------------------------------------------------------------------------
// kind "date": encode(jdn) -> string, decode(string) -> jdn
// kind "datetime": encode({jdn,sec,ticks}, src) -> string, decode(string) -> {jdn,sec,ticks}

const CODECS = [
  {
    id: "julian",
    name: "Proleptic Julian calendar date",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "The calendar Julius Caesar shipped in 46 BC: leap year every 4 years, no exceptions. Runs 13 days behind Gregorian from 1900-03-01 to 2100-02-28. Rendered as 'JULIAN YYYY-MM-DD'.",
    pattern: /^JULIAN (\d{4})-(\d{2})-(\d{2})$/,
    encode(jdn) {
      const [y, m, d] = jdnToJulian(jdn);
      return `JULIAN ${pad(y, 4)}-${pad(m, 2)}-${pad(d, 2)}`;
    },
    decode(v, m) {
      const [y, mo, d] = [+m[1], +m[2], +m[3]];
      if (y < 1) fail("E-DATE-RANGE", `'${v}': Julian year 0000 is not supported.`);
      if (mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo, isJulianLeap)) fail("E-DATE-INVALID", `'${v}' does not exist in the Julian calendar.`);
      return julianToJdn(y, mo, d);
    },
  },
  {
    id: "jdn",
    name: "Julian Day Number",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "Integer count of days since noon, 1 January 4713 BC (proleptic Julian), as beloved by astronomers. 2000-01-01 = 2451545.",
    pattern: /^[1-9]\d{6}$/,
    encode: (jdn) => String(jdn),
    decode: (v) => Number(v),
  },
  {
    id: "mjd",
    name: "Modified Julian Date",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "JDN − 2400001: day 0 is 1858-11-17, chosen by the Smithsonian so satellite orbits fit in fewer punched-card columns. Negative before 1858.",
    pattern: /^(?:0|-?[1-9]\d{0,6})$/,
    encode: (jdn) => String(jdn - JDN_MJD_EPOCH),
    decode: (v) => Number(v) + JDN_MJD_EPOCH,
  },
  {
    id: "lilian",
    name: "Lilian day number (IBM LE CEEDAYS)",
    kind: "date",
    min: "1582-10-15", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "Days since the Gregorian reform; day 1 = Friday 1582-10-15, as returned by IBM Language Environment CEEDAYS. Pre-reform dates are rejected, just like on z/OS.",
    rangeError: (iso) => `Lilian day numbers start at 1 = 1582-10-15; ${iso} predates the Gregorian reform and is rejected by CEEDAYS.`,
    pattern: /^[1-9]\d{0,6}$/,
    encode: (jdn) => String(jdn - JDN_LILIAN_DAY0),
    decode: (v) => Number(v) + JDN_LILIAN_DAY0,
  },
  {
    id: "yyddd",
    name: "Mainframe 'Julian' YYDDD",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: true, y2k: "broken",
    description: "Two-digit year + day-of-year, as punched by every 1970s batch job that called it 'Julian'. The century is discarded on encode and always assumed to be 19xx on decode.",
    pattern: /^(\d{2})(\d{3})$/,
    encode: (jdn) => `${yy2(ymd(jdn)[0])}${pad(dayOfYear(jdn), 3)}`,
    decode: (v, m) => ordinalToJdn(1900 + +m[1], +m[2], v, true),
  },
  {
    id: "cyyddd",
    name: "JD Edwards CYYDDD",
    kind: "date",
    min: "1900-01-01", max: "2899-12-31",
    lossy: false, y2k: "ok",
    description: "JD Edwards World/EnterpriseOne date: C = century − 19 (0 = 19xx, 1 = 20xx), YY, DDD. Y2K-compliant until 2899. Emitted as 6 digits; the 5-digit form JDE stores numerically for 19xx is accepted on decode.",
    rangeError: (iso) => `JD Edwards CYYDDD has a single century digit (0 = 19xx .. 9 = 28xx); ${iso} is outside 1900-01-01..2899-12-31.`,
    pattern: /^(\d)?(\d{2})(\d{3})$/,
    encode(jdn) {
      const y = ymd(jdn)[0];
      return `${fdiv(y, 100) - 19}${yy2(y)}${pad(dayOfYear(jdn), 3)}`;
    },
    decode: (v, m) => ordinalToJdn(1900 + 100 * +(m[1] ?? 0) + +m[2], +m[3], v, false),
  },
  {
    id: "yyyyddd",
    name: "Ordinal YYYYDDD",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "Four-digit year + day-of-year (ISO 8601 ordinal date without the hyphen), the Y2K remediation nobody budgeted for.",
    pattern: /^(\d{4})(\d{3})$/,
    encode: (jdn) => `${pad(ymd(jdn)[0], 4)}${pad(dayOfYear(jdn), 3)}`,
    decode(v, m) {
      if (+m[1] < 1) fail("E-DATE-RANGE", `'${v}': year 0000 is not supported.`);
      return ordinalToJdn(+m[1], +m[2], v, false);
    },
  },
  {
    id: "yymmdd",
    name: "YYMMDD (no Y2K window)",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: true, y2k: "broken",
    description: "Six digits, two of which used to be the century. Always decodes to 19xx: 2000-01-01 → '000101' → 1900-01-01.",
    pattern: /^(\d{2})(\d{2})(\d{2})$/,
    encode: (jdn) => { const [y, m, d] = ymd(jdn); return `${yy2(y)}${pad(m, 2)}${pad(d, 2)}`; },
    decode: (v, m) => twoDigitCivil(+m[1], +m[2], +m[3], v),
  },
  {
    id: "mmddyy",
    name: "MMDDYY (US, no Y2K window)",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: true, y2k: "broken",
    description: "The American order, for maximum ambiguity with DDMMYY. Always decodes to 19xx.",
    pattern: /^(\d{2})(\d{2})(\d{2})$/,
    encode: (jdn) => { const [y, m, d] = ymd(jdn); return `${pad(m, 2)}${pad(d, 2)}${yy2(y)}`; },
    decode: (v, m) => twoDigitCivil(+m[3], +m[1], +m[2], v),
  },
  {
    id: "ddmmyy",
    name: "DDMMYY (European, no Y2K window)",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: true, y2k: "broken",
    description: "The European order. Indistinguishable from MMDDYY for the first 12 days of every month. Always decodes to 19xx.",
    pattern: /^(\d{2})(\d{2})(\d{2})$/,
    encode: (jdn) => { const [y, m, d] = ymd(jdn); return `${pad(d, 2)}${pad(m, 2)}${yy2(y)}`; },
    decode: (v, m) => twoDigitCivil(+m[3], +m[2], +m[1], v),
  },
  {
    id: "excel1900",
    name: "Excel 1900 date system serial",
    kind: "date",
    min: "1900-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "Lotus 1-2-3-compatible serial: 1 = 1900-01-01, and serial 60 is the non-existent 1900-02-29, so every serial from 61 (1900-03-01) onward is one higher than the true day count. Bug preserved for compatibility since 1983.",
    rangeError: (iso) => `Excel's 1900 date system starts at serial 1 = 1900-01-01; ${iso} would need serial 0 or below, which Excel displays as '########'.`,
    pattern: /^[1-9]\d{0,6}$/,
    encode(jdn) {
      return String(jdn < J(1900, 3, 1) ? jdn - J(1899, 12, 31) : jdn - J(1899, 12, 30));
    },
    decode(v) {
      const s = Number(v);
      if (s === 60) {
        fail("E-EXCEL-PHANTOM", "Excel 1900 serial 60 is 1900-02-29, a date that never existed (1900 is not a leap year; Lotus 1-2-3 bug, preserved by Microsoft for compatibility).");
      }
      return s < 60 ? J(1899, 12, 31) + s : J(1899, 12, 30) + s;
    },
  },
  {
    id: "excel1904",
    name: "Excel 1904 date system serial (Mac)",
    kind: "date",
    min: "1904-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "Classic Mac Excel: 0 = 1904-01-01, sidestepping the Lotus bug by ignoring the first four years entirely. Copy-paste between workbooks silently shifts dates by 1462 days.",
    rangeError: (iso) => `Excel's 1904 date system starts at serial 0 = 1904-01-01; ${iso} predates it (negative serials are not supported).`,
    pattern: /^(?:0|[1-9]\d{0,6})$/,
    encode: (jdn) => String(jdn - J(1904, 1, 1)),
    decode: (v) => Number(v) + J(1904, 1, 1),
  },
  {
    id: "unix32",
    name: "Unix time, signed 32-bit",
    kind: "datetime",
    min: "1901-12-13T20:45:52Z", max: "2038-01-19T03:14:07Z",
    lossy: false, y2k: "ok",
    description: "Seconds since 1970-01-01T00:00:00Z in a signed 32-bit time_t. Y2K-proof, Y2038-doomed: 2038-01-19T03:14:08Z overflows. Sub-second precision is truncated.",
    pattern: /^(?:0|-?[1-9]\d{0,9})$/,
    encode(p, src) {
      const t = unixFromParts(p);
      unix32Check(t, src);
      return String(t);
    },
    decode(v) {
      const t = Number(v);
      unix32Check(t, `'${v}'`);
      return { jdn: JDN_UNIX_EPOCH + fdiv(t, 86400), sec: mod(t, 86400), ticks: 0 };
    },
  },
  {
    id: "vms",
    name: "OpenVMS 64-bit system time",
    kind: "datetime",
    min: "1858-11-17T00:00:00Z", max: "9999-12-31T23:59:59.9999999Z",
    lossy: false, y2k: "ok",
    description: "Unsigned count of 100-nanosecond ticks since 1858-11-17T00:00:00 (the MJD epoch), as a decimal string. Negative quadwords are VMS delta times, not absolute times, and are refused.",
    rangeError: (iso) => `VMS absolute time starts at 17-NOV-1858 00:00:00.00; ${iso} would be a negative quadword, which VMS interprets as a delta time.`,
    pattern: /^(?:0|[1-9]\d{0,18})$/,
    encode(p) {
      const t = BigInt(p.jdn - JDN_MJD_EPOCH) * VMS_TICKS_PER_DAY + BigInt(p.sec) * 10000000n + BigInt(p.ticks);
      return t.toString();
    },
    decode(v) {
      const t = BigInt(v);
      const days = t / VMS_TICKS_PER_DAY;
      const rem = t % VMS_TICKS_PER_DAY;
      const jdn = Number(days) + JDN_MJD_EPOCH;
      if (jdn > JDN_ISO_MAX) {
        fail("E-DATE-RANGE", `VMS time ${v} is after 9999-12-31; API MYSTIFIER's ISO profile ends there (OpenVMS itself lasts until 31-JUL-31086).`);
      }
      return { jdn, sec: Number(rem / 10000000n), ticks: Number(rem % 10000000n) };
    },
  },
  {
    id: "comp3",
    name: "COBOL PIC S9(6) COMP-3 YYMMDD",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: true, y2k: "broken",
    description: "YYMMDD as packed BCD with a leading pad nibble and sign nibble C, 4 bytes in hex: 1999-12-31 = 0991231C. Two-digit year, decodes to 19xx. Sign F (unsigned) also accepted; D (negative) is refused.",
    pattern: /^0(\d{6})([0-9A-F])$/i,
    encode: (jdn) => { const [y, m, d] = ymd(jdn); return `0${yy2(y)}${pad(m, 2)}${pad(d, 2)}C`; },
    decode(v, m) {
      const sign = m[2].toUpperCase();
      if (sign === "D" || sign === "B") fail("E-COMP3-SIGN", `'${v}': sign nibble ${sign} marks a negative packed decimal; dates cannot be negative.`);
      if (!"ACEF".includes(sign)) fail("E-COMP3-SIGN", `'${v}': '${sign}' is not a valid COMP-3 sign nibble (S0C7 data exception).`);
      const d = m[1];
      return twoDigitCivil(+d.slice(0, 2), +d.slice(2, 4), +d.slice(4, 6), v);
    },
  },
  {
    id: "ebcdic-zoned",
    name: "EBCDIC zoned decimal CCYYMMDD",
    kind: "date",
    min: "0001-01-01", max: "9999-12-31",
    lossy: false, y2k: "ok",
    description: "CCYYMMDD as 8 EBCDIC zoned-decimal bytes in hex: zone F on every digit except the last, which carries sign zone C. 1999-12-31 = F1F9F9F9F1F2F3C1.",
    pattern: /^((?:F[0-9]){7})([0-9A-F])([0-9])$/i,
    encode(jdn) {
      const [y, m, d] = ymd(jdn);
      const digits = `${pad(y, 4)}${pad(m, 2)}${pad(d, 2)}`;
      return [...digits].map((c, i) => (i === 7 ? "C" : "F") + c).join("");
    },
    decode(v, m) {
      const zone = m[2].toUpperCase();
      if (zone === "D" || zone === "B") fail("E-ZONED-SIGN", `'${v}': sign zone ${zone} marks a negative zoned decimal; dates cannot be negative.`);
      if (!"ACEF".includes(zone)) fail("E-ZONED-SIGN", `'${v}': '${zone}' is not a valid zoned-decimal sign zone (S0C7 data exception).`);
      const digits = m[1].replace(/F/gi, "") + m[3];
      const [y, mo, d] = [+digits.slice(0, 4), +digits.slice(4, 6), +digits.slice(6, 8)];
      if (y < 1) fail("E-DATE-RANGE", `'${v}': year 0000 is not supported.`);
      checkGregorian(y, mo, d, v);
      return J(y, mo, d);
    },
  },
  {
    id: "roman",
    name: "Roman numeral date",
    kind: "date",
    min: "0001-01-01", max: "3999-12-31",
    lossy: false, y2k: "ok",
    description: "Year-month-day in canonical Roman numerals, hyphen-separated: MCMXCIX-XII-XXXI. (The X-Client-Date-Roman header uses dots; this format uses hyphens.)",
    rangeError: (iso) => `${iso}: Roman numerals stop at MMMCMXCIX (3999); 4000 needs a vinculum, which is not in EBCDIC.`,
    pattern: /^([MDCLXVI]+)-([MDCLXVI]+)-([MDCLXVI]+)$/,
    encode: (jdn) => { const [y, m, d] = ymd(jdn); return `${toRoman(y)}-${toRoman(m)}-${toRoman(d)}`; },
    decode(v, m) {
      const [y, mo, d] = [fromRoman(m[1]), fromRoman(m[2]), fromRoman(m[3])];
      checkGregorian(y, mo, d, v);
      return J(y, mo, d);
    },
  },
  {
    id: "french-republican",
    name: "French Republican calendar",
    kind: "date",
    min: "1792-09-22", max: "1805-12-31",
    lossy: false, y2k: "ok",
    description: "Twelve 30-day months plus sansculottides, years in Roman numerals from 1 Vendémiaire an I (1792-09-22) to 10 Nivôse an XIV (1805-12-31). Sextile years are the historically observed III, VII, XI (N mod 4 = 3), not Romme's unenacted rule.",
    rangeError(iso) {
      try {
        frRangeCheck(parseIso(iso).jdn, iso);
      } catch (e) {
        return e.message;
      }
      return `${iso} is outside 1792-09-22..1805-12-31.`;
    },
    pattern: FR_RE,
    normalize: (v) => v.normalize("NFC").trim(),
    encode: frEncode,
    decode: (v) => frDecode(v),
  },
];

for (const c of CODECS) {
  c.minJdn = parseIso(c.min).jdn;
  c.maxJdn = parseIso(c.max).jdn;
}
const BY_ID = new Map(CODECS.map((c) => [c.id, c]));

const exampleOf = (c) => {
  try {
    return toFormat(c.kind === "datetime" ? "1999-12-31T23:59:59Z" : c.max < "1999" ? "1799-11-09" : "1999-12-31", c.id);
  } catch {
    return "";
  }
};

/**
 * Ordered list of supported formats.
 * { id, name, example, description, lossy, y2k: "broken"|"ok", kind: "date"|"datetime", range: { min, max } }
 * `example` encodes 1999-12-31 (or 1999-12-31T23:59:59Z, or 1799-11-09 = 18 Brumaire an VIII).
 */
export const FORMATS = Object.freeze(
  CODECS.map((c) => Object.freeze({
    id: c.id,
    name: c.name,
    example: exampleOf(c),
    description: c.description,
    lossy: c.lossy,
    y2k: c.y2k,
    kind: c.kind,
    range: Object.freeze({ min: c.min, max: c.max }),
  })),
);

function codecFor(id) {
  const c = BY_ID.get(id);
  if (!c) fail("E-FORMAT-UNKNOWN", `Unknown esoteric date format '${id}'. Supported: ${CODECS.map((x) => x.id).join(", ")}.`);
  return c;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Encode an ISO date ('YYYY-MM-DD') or datetime ('YYYY-MM-DDTHH:MM:SS[.f]Z|±HH:MM') in format `id`.
 * Date-only formats drop the time of day (after normalising to UTC); datetime formats treat a date as 00:00:00Z.
 * COMP-3 and EBCDIC zoned results are uppercase hex strings.
 */
export function toFormat(isoDate, id) {
  const c = codecFor(id);
  const p = parseIso(isoDate);
  if (c.kind === "datetime") {
    if (p.jdn < c.minJdn && c.rangeError) fail("E-DATE-RANGE", c.rangeError(isoDate));
    return c.encode(p, isoDate);
  }
  if (p.jdn < c.minJdn || p.jdn > c.maxJdn) {
    fail("E-DATE-RANGE", c.rangeError ? c.rangeError(isoDate) : `${c.name} cannot represent ${isoDate}: supported range is ${c.min}..${c.max}.`);
  }
  return c.encode(p.jdn);
}

/**
 * Decode `value` from format `id`. Returns 'YYYY-MM-DD' (Gregorian) for date formats,
 * 'YYYY-MM-DDTHH:MM:SSZ' (with '.fffffff' when sub-second ticks are present) for datetime formats.
 */
export function fromFormat(value, id) {
  const c = codecFor(id);
  if (typeof value === "number" && Number.isSafeInteger(value)) value = String(value);
  if (typeof value !== "string") fail("E-FORMAT", `${c.name} expects a string, got ${typeof value}.`);
  const v = c.normalize ? c.normalize(value) : value;
  const m = c.pattern.exec(v);
  if (!m) fail("E-FORMAT", `'${value}' is not a valid ${c.name} value (example: ${exampleOf(c)}).`);
  const out = c.decode(v, m);
  if (c.kind === "datetime") return dateTimeToIso(out);
  return jdnToIso(out);
}

/** True if `value` has the lexical shape of format `id` (it may still fail to decode). */
export function matchesFormat(value, id) {
  const c = codecFor(id);
  return typeof value === "string" && c.pattern.test(c.normalize ? c.normalize(value) : value);
}

function walk(node, path, visit) {
  if (typeof node === "string") return visit(node, path);
  if (Array.isArray(node)) return node.map((x, i) => walk(x, `${path}[${i}]`, visit));
  if (node && typeof node === "object") {
    // fromEntries defines own properties, so a JSON "__proto__" key survives as data.
    return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, walk(v, `${path}.${k}`, visit)]));
  }
  return node;
}

/**
 * Deep-walk a JSON value; every string that looks like an ISO date / datetime is replaced by its
 * encoding in format `id`. Input is not mutated. Strings that look like ISO but are invalid
 * (e.g. '2023-02-30') or out of the format's range are left unchanged and listed in `skipped`.
 * @returns {{ value: any, converted: number, skipped: Array<{ path: string, value: string, error: string }> }}
 */
export function transcodeJson(obj, id) {
  codecFor(id);
  let converted = 0;
  const skipped = [];
  const value = walk(obj, "$", (s, path) => {
    if (!looksLikeIso(s)) return s;
    try {
      const r = toFormat(s, id);
      converted++;
      return r;
    } catch (e) {
      skipped.push({ path, value: s, error: e.message });
      return s;
    }
  });
  return { value, converted, skipped };
}

/**
 * Reverse of transcodeJson: every string with the lexical shape of format `id` is decoded back to ISO.
 * Strings of the right shape that fail to decode (Excel serial 60, '000229' ...) are left unchanged
 * and listed in `skipped`; strings of any other shape are left alone silently.
 * Note: purely numeric formats (jdn, excel1900, unix32 ...) will claim any matching digit string.
 */
export function untranscodeJson(obj, id) {
  const c = codecFor(id);
  let converted = 0;
  const skipped = [];
  const value = walk(obj, "$", (s, path) => {
    if (!c.pattern.test(c.normalize ? c.normalize(s) : s)) return s;
    try {
      const r = fromFormat(s, id);
      converted++;
      return r;
    } catch (e) {
      skipped.push({ path, value: s, error: e.message });
      return s;
    }
  });
  return { value, converted, skipped };
}

/**
 * Demonstrate the millennium rollover in format `id`: take `value` (default 1999-12-31; either an
 * ISO date/datetime or a value already encoded in `id`, e.g. '991231'), encode it and the following
 * day, decode both back, and report how many days the format thinks elapsed overnight.
 * @returns {{ format, y2k, before: {iso, encoded, decoded, error}, after: {...}, elapsedDays, survived, verdict }}
 */
export function y2kRollover(value = "1999-12-31", id = "yymmdd") {
  const c = codecFor(id);
  const p = parseIso(looksLikeIso(value) ? value : fromFormat(value, id));
  const nextIso = c.kind === "datetime"
    ? dateTimeToIso({ ...p, jdn: p.jdn + 1 })
    : jdnToIso(p.jdn + 1);
  const leg = (iso) => {
    const r = { iso, encoded: null, decoded: null, error: null };
    try {
      r.encoded = toFormat(iso, id);
      r.decoded = fromFormat(r.encoded, id);
    } catch (e) {
      r.error = e.message;
    }
    return r;
  };
  const before = leg(c.kind === "datetime" ? dateTimeToIso(p) : jdnToIso(p.jdn));
  const after = leg(nextIso);
  let elapsedDays = null;
  if (before.decoded && after.decoded) elapsedDays = parseIso(after.decoded).jdn - parseIso(before.decoded).jdn;
  const survived = elapsedDays === 1 && after.decoded === after.iso;
  let verdict;
  if (survived) verdict = `${c.name} survived: ${before.encoded} -> ${after.encoded} is one day.`;
  else if (elapsedDays !== null) verdict = `${c.name} rolled over: ${before.encoded} -> ${after.encoded} decodes as ${after.decoded}, i.e. ${elapsedDays} days elapsed overnight.`;
  else verdict = `${c.name} failed: ${before.error || after.error}`;
  return { format: id, y2k: c.y2k, before, after, elapsedDays, survived, verdict };
}

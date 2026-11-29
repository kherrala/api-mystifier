import test from "node:test";
import assert from "node:assert/strict";
import {
  FORMATS,
  toFormat,
  fromFormat,
  transcodeJson,
  untranscodeJson,
  y2kRollover,
  weekdayFor,
  gregorianToJdn,
  jdnToGregorian,
  julianToJdn,
  jdnToIso,
  toRoman,
  fromRoman,
  EsotericDateError,
} from "../netlify/lib/esoteric_dates.mjs";

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// Seeded PRNG (mulberry32) so failures are reproducible.
function rng(seed) {
  return () => {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const randInt = (r, lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
const pad = (n, w) => String(n).padStart(w, "0");

// Independent oracle: JS Date (proleptic Gregorian) day count, used only in tests.
function dateOracleJdn(y, m, d) {
  const dt = new Date(0);
  dt.setUTCFullYear(y, m - 1, d);
  dt.setUTCHours(0, 0, 0, 0);
  return Math.floor(dt.getTime() / 86400000) + 2440588; // JDN of 1970-01-01 = 2440588
}
function dateOracleIso(jdn) {
  const dt = new Date((jdn - 2440588) * 86400000);
  return `${pad(dt.getUTCFullYear(), 4)}-${pad(dt.getUTCMonth() + 1, 2)}-${pad(dt.getUTCDate(), 2)}`;
}
const isoToJdn = (iso) => gregorianToJdn(+iso.slice(0, 4), +iso.slice(5, 7), +iso.slice(8, 10));

function randomIsoBetween(r, minIso, maxIso) {
  return jdnToIso(randInt(r, isoToJdn(minIso), isoToJdn(maxIso.slice(0, 10))));
}

const throwsCode = (fn, code, re) =>
  assert.throws(fn, (e) => e instanceof EsotericDateError && e.code === code && (!re || re.test(e.message)));

const fmt = (id) => FORMATS.find((f) => f.id === id);

// ---------------------------------------------------------------------------
// Calendar core vs. Date oracle
// ---------------------------------------------------------------------------

test("Gregorian <-> JDN agrees with Date over 0001..9999", () => {
  const r = rng(1);
  for (let i = 0; i < 20000; i++) {
    const y = randInt(r, 1, 9999);
    const m = randInt(r, 1, 12);
    const d = randInt(r, 1, 28);
    const jdn = gregorianToJdn(y, m, d);
    assert.equal(jdn, dateOracleJdn(y, m, d), `${y}-${m}-${d}`);
    assert.deepEqual(jdnToGregorian(jdn), [y, m, d]);
    assert.equal(jdnToIso(jdn), dateOracleIso(jdn));
  }
  // Month ends incl. leap days and century years.
  for (const iso of ["1900-02-28", "1900-03-01", "2000-02-29", "2100-02-28", "0004-02-29", "9999-12-31", "0001-01-01"]) {
    assert.equal(isoToJdn(iso), dateOracleJdn(+iso.slice(0, 4), +iso.slice(5, 7), +iso.slice(8, 10)));
  }
});

test("Doomsday weekdayFor agrees with Date.getUTCDay", () => {
  const names = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const r = rng(2);
  for (let i = 0; i < 5000; i++) {
    const iso = randomIsoBetween(r, "0001-01-01", "9999-12-31");
    const dt = new Date((isoToJdn(iso) - 2440588) * 86400000);
    assert.equal(weekdayFor(iso), names[dt.getUTCDay()], iso);
  }
  assert.equal(weekdayFor("2026-11-29"), "Sunday");
  assert.equal(weekdayFor("1582-10-15"), "Friday");
  assert.equal(weekdayFor("2000-02-29"), "Tuesday");
  assert.equal(weekdayFor("1999-12-31T23:59:59Z"), "Friday");
});

// ---------------------------------------------------------------------------
// FORMATS metadata
// ---------------------------------------------------------------------------

test("FORMATS lists every format with the required fields", () => {
  const ids = FORMATS.map((f) => f.id);
  assert.deepEqual(ids, [
    "julian", "jdn", "mjd", "lilian", "yyddd", "cyyddd", "yyyyddd", "yymmdd", "mmddyy", "ddmmyy",
    "excel1900", "excel1904", "unix32", "vms", "comp3", "ebcdic-zoned", "roman", "french-republican",
  ]);
  for (const f of FORMATS) {
    assert.equal(typeof f.name, "string");
    assert.ok(f.example.length > 0, `${f.id} has an example`);
    assert.equal(typeof f.description, "string");
    assert.equal(typeof f.lossy, "boolean");
    assert.ok(f.y2k === "ok" || f.y2k === "broken");
    assert.ok(f.kind === "date" || f.kind === "datetime");
  }
  const broken = FORMATS.filter((f) => f.y2k === "broken").map((f) => f.id);
  assert.deepEqual(broken, ["yyddd", "yymmdd", "mmddyy", "ddmmyy", "comp3"]);
  assert.deepEqual(FORMATS.filter((f) => f.lossy).map((f) => f.id), broken);
  assert.equal(fmt("roman").example, "MCMXCIX-XII-XXXI");
  assert.equal(fmt("julian").example, "JULIAN 1999-12-18");
  assert.equal(fmt("comp3").example, "0991231C");
  throwsCode(() => toFormat("2000-01-01", "iso8601"), "E-FORMAT-UNKNOWN");
});

// ---------------------------------------------------------------------------
// Reference values
// ---------------------------------------------------------------------------

test("Julian Day Number, MJD, Lilian reference values", () => {
  // JDN 2451545 = 2000-01-01 (J2000.0 is JD 2451545.0 = noon of that day)
  assert.equal(toFormat("2000-01-01", "jdn"), "2451545");
  assert.equal(fromFormat("2451545", "jdn"), "2000-01-01");
  // Unix epoch: JDN 2440588 (2440587.5 + 0.5)
  assert.equal(toFormat("1970-01-01", "jdn"), "2440588");
  // MJD = JD − 2400000.5, so MJD 0 = 1858-11-17
  assert.equal(toFormat("1858-11-17", "mjd"), "0");
  assert.equal(toFormat("2000-01-01", "mjd"), "51544");
  assert.equal(toFormat("1858-11-16", "mjd"), "-1");
  assert.equal(fromFormat("-1", "mjd"), "1858-11-16");
  // Lilian: day 1 = 1582-10-15; 2000-01-01 = 2451545 − 2299160 = 152385
  assert.equal(toFormat("1582-10-15", "lilian"), "1");
  assert.equal(toFormat("2000-01-01", "lilian"), "152385");
  assert.equal(fromFormat("1", "lilian"), "1582-10-15");
  throwsCode(() => toFormat("1582-10-14", "lilian"), "E-DATE-RANGE", /CEEDAYS/);
  throwsCode(() => fromFormat("0", "lilian"), "E-FORMAT");
});

test("Proleptic Julian calendar reference values", () => {
  assert.equal(toFormat("2000-01-01", "julian"), "JULIAN 1999-12-19");
  assert.equal(toFormat("1999-12-31", "julian"), "JULIAN 1999-12-18");
  assert.equal(toFormat("1582-10-15", "julian"), "JULIAN 1582-10-05"); // the reform: Thu 4 Oct (J) -> Fri 15 Oct (G)
  assert.equal(fromFormat("JULIAN 1582-10-04", "julian"), "1582-10-14");
  // 1900 is a Julian leap year but not a Gregorian one: Julian Feb 29 1900 exists and is Gregorian 1900-03-13.
  assert.equal(fromFormat("JULIAN 1900-02-29", "julian"), "1900-03-13");
  assert.equal(fromFormat("JULIAN 1900-02-28", "julian"), "1900-03-12");
  // Offset is 12 days in 1800s, 13 days 1900-03-01..2100-02-28, 14 after.
  assert.equal(toFormat("1900-02-28", "julian"), "JULIAN 1900-02-16");
  assert.equal(toFormat("2100-03-14", "julian"), "JULIAN 2100-02-29");
  // Offset is 0 in the 3rd century (200-03-01 .. 300-02-28) and −1 in AD 100..200.
  assert.equal(toFormat("0250-06-15", "julian"), "JULIAN 0250-06-15");
  assert.equal(toFormat("0150-06-15", "julian"), "JULIAN 0150-06-16");
  assert.equal(toFormat("0001-01-01", "julian"), "JULIAN 0001-01-03");
  // Julian 0001-01-01 is Gregorian 0000-12-30, outside our ISO profile.
  throwsCode(() => fromFormat("JULIAN 0001-01-01", "julian"), "E-DATE-RANGE");
  throwsCode(() => fromFormat("JULIAN 1901-02-29", "julian"), "E-DATE-INVALID");
});

test("Julian calendar: independent check via century offset formula", () => {
  // For a Julian date Y-M-D with M >= 3 (else use Y-1), the Gregorian date is
  // the same Y-M-D shifted later by (floor(Y/100) − floor(Y/400) − 2) days
  // (e.g. Julian 1999-12-19 = Gregorian 1999-12-19 + 13 days = 2000-01-01).
  const r = rng(3);
  for (let i = 0; i < 5000; i++) {
    const y = randInt(r, 2, 9990);
    const m = randInt(r, 1, 12);
    const d = randInt(r, 1, 28);
    const yc = m >= 3 ? y : y - 1;
    const offset = Math.floor(yc / 100) - Math.floor(yc / 400) - 2;
    assert.equal(julianToJdn(y, m, d), dateOracleJdn(y, m, d) + offset, `Julian ${y}-${m}-${d}`);
  }
});

test("Mainframe ordinal dates", () => {
  assert.equal(toFormat("1999-12-31", "yyddd"), "99365");
  assert.equal(toFormat("2000-01-01", "yyddd"), "00001");
  assert.equal(fromFormat("00001", "yyddd"), "1900-01-01"); // the joke
  // 2000-12-31 is day 366 of a leap year; 1900 has no day 366.
  assert.equal(toFormat("2000-12-31", "yyddd"), "00366");
  throwsCode(() => fromFormat("00366", "yyddd"), "E-DATE-INVALID", /day 366 of 1900 does not exist/);

  // JD Edwards: 2026-11-29 = day 333 of 2026 -> 1 26 333
  assert.equal(toFormat("2026-11-29", "cyyddd"), "126333");
  assert.equal(fromFormat("126333", "cyyddd"), "2026-11-29");
  assert.equal(toFormat("1999-12-31", "cyyddd"), "099365");
  assert.equal(fromFormat("99365", "cyyddd"), "1999-12-31"); // JDE numeric 5-digit form
  assert.equal(fromFormat("100001", "cyyddd"), "2000-01-01");
  assert.equal(fromFormat("100366", "cyyddd"), "2000-12-31");
  throwsCode(() => toFormat("1899-12-31", "cyyddd"), "E-DATE-RANGE", /single century digit/);
  throwsCode(() => toFormat("2900-01-01", "cyyddd"), "E-DATE-RANGE");
  for (let y = 1900; y <= 2899; y += 37) {
    const iso = `${y}-03-01`;
    assert.equal(fromFormat(toFormat(iso, "cyyddd"), "cyyddd"), iso);
  }

  assert.equal(toFormat("2026-11-29", "yyyyddd"), "2026333");
  assert.equal(fromFormat("2024366", "yyyyddd"), "2024-12-31");
  throwsCode(() => fromFormat("2023366", "yyyyddd"), "E-DATE-INVALID");
});

test("Two-digit civil formats collapse 2000 into 1900", () => {
  for (const [id, enc] of [["yymmdd", "000101"], ["mmddyy", "010100"], ["ddmmyy", "010100"]]) {
    assert.equal(toFormat("2000-01-01", id), enc);
    assert.equal(fromFormat(enc, id), "1900-01-01");
  }
  assert.equal(toFormat("1999-12-31", "mmddyy"), "123199");
  assert.equal(toFormat("1999-12-31", "ddmmyy"), "311299");
  assert.equal(toFormat("2026-11-29", "yymmdd"), "261129");
  assert.equal(fromFormat("261129", "yymmdd"), "1926-11-29");
  throwsCode(() => fromFormat("000229", "yymmdd"), "E-DATE-INVALID", /1900-02-29 does not exist/);
  throwsCode(() => fromFormat("131299", "mmddyy"), "E-DATE-INVALID", /month 13/);
});

test("Excel 1900 (Lotus bug) and 1904 serials", () => {
  assert.equal(toFormat("1900-01-01", "excel1900"), "1");
  assert.equal(toFormat("1900-02-28", "excel1900"), "59");
  assert.equal(toFormat("1900-03-01", "excel1900"), "61");
  assert.equal(fromFormat("61", "excel1900"), "1900-03-01");
  assert.equal(fromFormat("59", "excel1900"), "1900-02-28");
  // 2026-11-29: days since 1899-12-30 = JDN 2461374 − 2415019 = 46355
  assert.equal(gregorianToJdn(2026, 11, 29) - gregorianToJdn(1899, 12, 30), 46355);
  assert.equal(toFormat("2026-11-29", "excel1900"), "46355");
  assert.equal(toFormat("2000-01-01", "excel1900"), "36526");
  assert.equal(fromFormat("2958465", "excel1900"), "9999-12-31");
  throwsCode(() => fromFormat("60", "excel1900"), "E-EXCEL-PHANTOM", /1900-02-29/);
  throwsCode(() => fromFormat("0", "excel1900"), "E-FORMAT");
  throwsCode(() => toFormat("1899-12-31", "excel1900"), "E-DATE-RANGE", /########/);
  // No date ever encodes to the phantom serial.
  for (let j = gregorianToJdn(1900, 1, 1); j < gregorianToJdn(1901, 1, 1); j++) {
    assert.notEqual(toFormat(jdnToIso(j), "excel1900"), "60");
  }

  // 1904 system: serial 0 = 1904-01-01; 2026-11-29 = 46355 − 1462 = 44893
  assert.equal(toFormat("1904-01-01", "excel1904"), "0");
  assert.equal(toFormat("2026-11-29", "excel1904"), "44893");
  assert.equal(gregorianToJdn(2026, 11, 29) - gregorianToJdn(1904, 1, 1), 44893);
  assert.equal(fromFormat("44893", "excel1904"), "2026-11-29");
  throwsCode(() => toFormat("1903-12-31", "excel1904"), "E-DATE-RANGE");
});

test("unix32 limits and Y2038", () => {
  assert.equal(toFormat("1970-01-01T00:00:00Z", "unix32"), "0");
  assert.equal(toFormat("1970-01-01", "unix32"), "0");
  assert.equal(toFormat("2038-01-19T03:14:07Z", "unix32"), "2147483647");
  assert.equal(fromFormat("2147483647", "unix32"), "2038-01-19T03:14:07Z");
  throwsCode(() => toFormat("2038-01-19T03:14:08Z", "unix32"), "E-Y2038", /overflows a signed 32-bit time_t/);
  throwsCode(() => fromFormat("2147483648", "unix32"), "E-Y2038");
  assert.equal(toFormat("1901-12-13T20:45:52Z", "unix32"), "-2147483648");
  assert.equal(fromFormat("-2147483648", "unix32"), "1901-12-13T20:45:52Z");
  throwsCode(() => toFormat("1901-12-13T20:45:51Z", "unix32"), "E-Y2038", /underflows/);
  assert.equal(fromFormat("-1", "unix32"), "1969-12-31T23:59:59Z");
  // Timezone offsets are normalised to UTC; fractions truncated.
  assert.equal(toFormat("2000-01-01T02:00:00.999+02:00", "unix32"), String(Date.UTC(2000, 0, 1) / 1000));
  assert.equal(toFormat("1999-12-31T23:59:59Z", "unix32"), String(Date.UTC(1999, 11, 31, 23, 59, 59) / 1000));
});

test("OpenVMS 100 ns ticks since 1858-11-17", () => {
  assert.equal(toFormat("1858-11-17T00:00:00Z", "vms"), "0");
  assert.equal(fromFormat("0", "vms"), "1858-11-17T00:00:00Z");
  // Unix epoch is 40587 days after the VMS epoch (= MJD 40587).
  assert.equal(toFormat("1970-01-01T00:00:00Z", "vms"), String(40587n * 864000000000n));
  assert.equal(toFormat("1970-01-01T00:00:00.0000001Z", "vms"), "35067168000000001");
  assert.equal(fromFormat("35067168000000001", "vms"), "1970-01-01T00:00:00.0000001Z");
  assert.equal(toFormat("9999-12-31T23:59:59.9999999Z", "vms"), String(BigInt(2973483 + 1) * 864000000000n - 1n));
  throwsCode(() => toFormat("1858-11-16T23:59:59Z", "vms"), "E-DATE-RANGE", /delta time/);
  throwsCode(() => fromFormat("-5", "vms"), "E-FORMAT");
});

test("COMP-3 packed and EBCDIC zoned decimal", () => {
  assert.equal(toFormat("1999-12-31", "comp3"), "0991231C");
  assert.equal(fromFormat("0991231C", "comp3"), "1999-12-31");
  assert.equal(fromFormat("0991231f", "comp3"), "1999-12-31"); // unsigned F accepted
  assert.equal(toFormat("2000-01-01", "comp3"), "0000101C");
  assert.equal(fromFormat("0000101C", "comp3"), "1900-01-01");
  throwsCode(() => fromFormat("0991231D", "comp3"), "E-COMP3-SIGN", /negative/);
  throwsCode(() => fromFormat("09912317", "comp3"), "E-COMP3-SIGN");

  assert.equal(toFormat("1999-12-31", "ebcdic-zoned"), "F1F9F9F9F1F2F3C1");
  assert.equal(toFormat("2026-11-29", "ebcdic-zoned"), "F2F0F2F6F1F1F2C9");
  assert.equal(fromFormat("F2F0F2F6F1F1F2C9", "ebcdic-zoned"), "2026-11-29");
  assert.equal(fromFormat("F2F0F0F0F0F1F0C1", "ebcdic-zoned"), "2000-01-01");
  throwsCode(() => fromFormat("F1F9F9F9F1F2F3D1", "ebcdic-zoned"), "E-ZONED-SIGN");
  throwsCode(() => fromFormat("F1F9F9F9F0F2F3C0", "ebcdic-zoned"), "E-DATE-INVALID");
});

test("Roman numeral dates", () => {
  assert.equal(toFormat("1999-12-31", "roman"), "MCMXCIX-XII-XXXI");
  assert.equal(toFormat("2026-11-29", "roman"), "MMXXVI-XI-XXIX");
  assert.equal(fromFormat("MMXXVI-XI-XXIX", "roman"), "2026-11-29");
  assert.equal(toFormat("3999-12-31", "roman"), "MMMCMXCIX-XII-XXXI");
  throwsCode(() => toFormat("4000-01-01", "roman"), "E-DATE-RANGE", /vinculum/);
  throwsCode(() => fromFormat("MCMXCVIIII-XII-XXXI", "roman"), "E-ROMAN-INVALID");
  throwsCode(() => fromFormat("MCM-II-XXIX", "roman"), "E-DATE-INVALID");
  for (let n = 1; n <= 3999; n++) assert.equal(fromRoman(toRoman(n)), n);
});

test("French Republican calendar", () => {
  assert.equal(toFormat("1792-09-22", "french-republican"), "1 Vendémiaire an I");
  assert.equal(fromFormat("1 Vendémiaire an I", "french-republican"), "1792-09-22");
  assert.equal(fromFormat("1er vendémiaire an I", "french-republican"), "1792-09-22");
  // Coup of 18 Brumaire an VIII = 1799-11-09; fall of Robespierre 9 Thermidor an II = 1794-07-27.
  assert.equal(fromFormat("18 Brumaire an VIII", "french-republican"), "1799-11-09");
  assert.equal(fromFormat("9 Thermidor an II", "french-republican"), "1794-07-27");
  // 13 Vendémiaire an IV (whiff of grapeshot) = 1795-10-05
  assert.equal(fromFormat("13 Vendémiaire an IV", "french-republican"), "1795-10-05");
  assert.equal(toFormat("1799-12-31", "french-republican"), "10 Nivôse an VIII");
  // NFD input (decomposed accents) is normalised.
  assert.equal(fromFormat("10 Nivôse an VIII".normalize("NFD"), "french-republican"), "1799-12-31");
  // Sextile an III: the 6th sansculottide exists, then an IV starts on 23 September.
  assert.equal(toFormat("1795-09-22", "french-republican"), "jour de la Révolution an III");
  assert.equal(toFormat("1795-09-23", "french-republican"), "1 Vendémiaire an IV");
  assert.equal(toFormat("1794-09-21", "french-republican"), "jour des Récompenses an II");
  throwsCode(() => fromFormat("jour de la Révolution an II", "french-republican"), "E-DATE-INVALID", /sextile/);
  assert.equal(toFormat("1805-12-31", "french-republican"), "10 Nivôse an XIV");
  throwsCode(() => toFormat("1806-01-01", "french-republican"), "E-DATE-RANGE", /abolished/);
  throwsCode(() => fromFormat("11 Nivôse an XIV", "french-republican"), "E-FRENCH-RANGE", /abolished/);
  throwsCode(() => toFormat("1792-09-21", "french-republican"), "E-DATE-RANGE", /ancien régime/);
  throwsCode(() => toFormat("2000-01-01", "french-republican"), "E-DATE-RANGE");
  throwsCode(() => fromFormat("31 Nivôse an II", "french-republican"), "E-DATE-INVALID");
});

// ---------------------------------------------------------------------------
// Round-trip properties
// ---------------------------------------------------------------------------

test("round-trip: every non-lossy format, random dates within its range + edges", () => {
  const r = rng(42);
  for (const f of FORMATS.filter((x) => !x.lossy)) {
    const lo = f.range.min < "0100-01-01" ? "0100-01-01" : f.range.min;
    const hi = f.range.max;
    const samples = [];
    if (f.kind === "date") {
      samples.push(f.range.min, hi.slice(0, 10));
      for (const y of [1600, 1700, 1900, 2000, 2100, 2400]) {
        for (const md of ["02-28", "03-01", "12-31", "01-01"]) samples.push(`${y}-${md}`);
      }
      samples.push("2000-02-29", "2024-02-29", "1600-02-29");
      for (let i = 0; i < 3000; i++) samples.push(randomIsoBetween(r, lo, hi));
      for (const iso of samples) {
        const j = isoToJdn(iso);
        if (j < isoToJdn(f.range.min) || j > isoToJdn(hi.slice(0, 10))) continue;
        const enc = toFormat(iso, f.id);
        assert.equal(fromFormat(enc, f.id), iso, `${f.id}: ${iso} -> ${enc}`);
      }
    } else {
      const loS = f.id === "unix32" ? -2147483648 : (isoToJdn(f.range.min.slice(0, 10)) - 2440588) * 86400;
      const hiS = f.id === "unix32" ? 2147483647 : (isoToJdn("9999-12-31") - 2440588) * 86400 + 86399;
      for (let i = 0; i < 3000; i++) {
        const s = randInt(r, loS, hiS);
        const jdn = 2440588 + Math.floor(s / 86400);
        const sod = ((s % 86400) + 86400) % 86400;
        let iso = `${jdnToIso(jdn)}T${pad(Math.floor(sod / 3600), 2)}:${pad(Math.floor((sod % 3600) / 60), 2)}:${pad(sod % 60, 2)}`;
        if (f.id === "vms" && i % 2) iso += `.${pad(randInt(r, 1, 9999999), 7)}`.replace(/0+$/, "");
        iso += "Z";
        const enc = toFormat(iso, f.id);
        const expected = iso.replace(/\.(\d+)Z$/, (_, d) => `.${d.padEnd(7, "0")}Z`);
        assert.equal(fromFormat(enc, f.id), expected, `${f.id}: ${iso} -> ${enc}`);
      }
    }
    // Just outside the range throws (when the range is narrower than the ISO profile).
    if (f.kind === "date" && f.range.min > "0001-01-01") {
      assert.throws(() => toFormat(jdnToIso(isoToJdn(f.range.min) - 1), f.id), EsotericDateError, f.id);
    }
    if (f.kind === "date" && f.range.max < "9999-12-31") {
      assert.throws(() => toFormat(jdnToIso(isoToJdn(f.range.max) + 1), f.id), EsotericDateError, f.id);
    }
  }
});

test("lossy formats: exact round-trip inside 1900–1999, century forgotten outside", () => {
  const r = rng(7);
  for (const f of FORMATS.filter((x) => x.lossy)) {
    for (let i = 0; i < 2000; i++) {
      const iso = randomIsoBetween(r, "1900-01-01", "1999-12-31");
      assert.equal(fromFormat(toFormat(iso, f.id), f.id), iso, `${f.id}: ${iso}`);
    }
    for (let i = 0; i < 500; i++) {
      const iso = randomIsoBetween(r, "0100-01-01", "9999-12-31");
      const enc = toFormat(iso, f.id);
      let dec;
      try {
        dec = fromFormat(enc, f.id);
      } catch (e) {
        // Only Feb 29 / day 366 of a 19xx non-leap year may fail.
        assert.ok(/does not exist/.test(e.message), `${f.id}: ${iso}: ${e.message}`);
        continue;
      }
      assert.equal(dec.slice(0, 2), "19", `${f.id}: ${iso} -> ${dec}`);
      if (f.id === "yyddd") {
        // Ordinal is kept, so in leap years after Feb the civil date shifts by a day (00-12-14 -> 1900-12-15).
        assert.equal(toFormat(dec, "yyyyddd").slice(2), toFormat(iso, "yyyyddd").slice(2), `${f.id}: ${iso} keeps YYDDD`);
      } else {
        assert.equal(dec.slice(2), iso.slice(2), `${f.id}: ${iso} keeps YY-MM-DD`);
      }
      assert.equal(toFormat(dec, f.id), enc, `${f.id}: idempotent`);
    }
    assert.equal(fromFormat(toFormat("2000-01-01", f.id), f.id), "1900-01-01", f.id);
  }
});

// ---------------------------------------------------------------------------
// Y2K rollover demo
// ---------------------------------------------------------------------------

test("y2kRollover shows the millennium going backwards a century", () => {
  const yy = y2kRollover("1999-12-31", "yymmdd");
  assert.equal(yy.before.encoded, "991231");
  assert.equal(yy.after.encoded, "000101");
  assert.equal(yy.after.decoded, "1900-01-01");
  assert.equal(yy.elapsedDays, -36523); // 1999-12-31 -> 1900-01-01
  assert.equal(yy.survived, false);
  // Already-encoded input is accepted too.
  assert.deepEqual(y2kRollover("991231", "yymmdd"), yy);
  assert.equal(y2kRollover("0991231C", "comp3").after.encoded, "0000101C");
  for (const id of ["yyddd", "mmddyy", "ddmmyy", "comp3"]) {
    const rr = y2kRollover(undefined, id);
    assert.equal(rr.survived, false, id);
    assert.equal(rr.elapsedDays, -36523, id);
  }
  for (const id of ["cyyddd", "yyyyddd", "excel1900", "jdn", "julian", "roman", "ebcdic-zoned", "unix32", "vms"]) {
    const rr = y2kRollover("1999-12-31", id);
    assert.equal(rr.survived, true, `${id}: ${rr.verdict}`);
    assert.equal(rr.elapsedDays, 1, id);
  }
  assert.equal(y2kRollover("1999-12-31", "cyyddd").after.encoded, "100001");
  const fr = y2kRollover("1999-12-31", "french-republican");
  assert.equal(fr.survived, false);
  assert.match(fr.verdict, /abolished/);
  // Y2038 for unix32
  const u = y2kRollover("2038-01-18T03:14:08Z", "unix32");
  assert.equal(u.survived, false);
  assert.match(u.after.error, /Y2038/);
});

// ---------------------------------------------------------------------------
// JSON transcoding
// ---------------------------------------------------------------------------

test("transcodeJson / untranscodeJson on a nested object", () => {
  const input = {
    orderId: "PO-4711",
    createdAt: "2026-11-29T12:30:00Z",
    lines: [
      { sku: "HDMI-GOLD", shipDate: "2026-12-01", qty: 2 },
      { sku: "POWER-CABLE", shipDate: "2000-02-29", note: "not a date: 2026-11-29 inside text" },
    ],
    audit: { approvedOn: "1999-12-31", bogus: "2023-02-30", nested: [["2038-01-20"], null, true, 42] },
  };
  const snapshot = JSON.stringify(input);

  const ex = transcodeJson(input, "excel1900");
  assert.equal(JSON.stringify(input), snapshot, "input not mutated");
  assert.equal(ex.converted, 5);
  assert.equal(ex.value.createdAt, "46355"); // time dropped by date-only format
  assert.equal(ex.value.lines[0].shipDate, "46357");
  assert.equal(ex.value.lines[1].shipDate, "36585");
  assert.equal(ex.value.lines[1].note, "not a date: 2026-11-29 inside text");
  assert.equal(ex.value.audit.approvedOn, "36525");
  assert.equal(ex.value.audit.bogus, "2023-02-30");
  assert.deepEqual(ex.value.audit.nested, [["50425"], null, true, 42]);
  assert.equal(ex.value.orderId, "PO-4711");
  assert.equal(ex.value.lines[0].qty, 2);
  assert.equal(transcodeJson({ t: "2038-01-19" }, "unix32").value.t, "2147472000"); // midnight still fits
  assert.equal(ex.skipped.length, 1);
  assert.equal(ex.skipped[0].path, "$.audit.bogus");

  const back = untranscodeJson(ex.value, "excel1900");
  assert.equal(back.converted, 5);
  assert.equal(back.value.createdAt, "2026-11-29");
  assert.equal(back.value.lines[1].shipDate, "2000-02-29");
  assert.equal(back.value.audit.nested[0][0], "2038-01-20");
  assert.equal(back.value.orderId, "PO-4711");
  assert.equal(back.value.audit.bogus, "2023-02-30");

  // Two-digit year: the leap day of 2000 cannot come back, everything else lands in 19xx.
  assert.equal(fromFormat("00350", "yyddd"), "1900-12-16"); // 2000-12-15 (day 350) comes back as 1900-12-16
  const yy = transcodeJson(input, "yymmdd");
  assert.equal(yy.value.lines[1].shipDate, "000229");
  const yyBack = untranscodeJson(yy.value, "yymmdd");
  assert.equal(yyBack.value.createdAt, "1926-11-29");
  assert.equal(yyBack.value.audit.nested[0][0], "1938-01-20");
  assert.equal(yyBack.value.lines[1].shipDate, "000229");
  assert.equal(yyBack.skipped.length, 1);
  assert.match(yyBack.skipped[0].error, /1900-02-29 does not exist/);

  // Datetime formats keep the time; out-of-range values are skipped, not thrown.
  const ux = transcodeJson(input, "unix32");
  assert.equal(ux.value.createdAt, String(Date.UTC(2026, 10, 29, 12, 30) / 1000));
  assert.equal(ux.value.audit.nested[0][0], "2038-01-20");
  assert.ok(ux.skipped.some((s) => s.path === "$.audit.nested[0][0]" && /Y2038/.test(s.error)));
  assert.equal(untranscodeJson(ux.value, "unix32").value.createdAt, "2026-11-29T12:30:00Z");

  // French Republican: every modern date is skipped.
  const fr = transcodeJson(input, "french-republican");
  assert.equal(fr.converted, 0);
  assert.equal(fr.skipped.length, 6);
  // A JSON "__proto__" key is kept as data, not turned into a prototype.
  const proto = transcodeJson(JSON.parse('{"__proto__": {"d": "1999-12-31"}}'), "jdn");
  assert.ok(Object.hasOwn(proto.value, "__proto__"));
  assert.equal(proto.value["__proto__"].d, "2451544");
  // Scalars and arrays at the top level.
  assert.deepEqual(transcodeJson("1999-12-31", "roman"), { value: "MCMXCIX-XII-XXXI", converted: 1, skipped: [] });
  assert.deepEqual(untranscodeJson(["MCMXCIX-XII-XXXI", "hello"], "roman").value, ["1999-12-31", "hello"]);
});

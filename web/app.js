(() => {
  // =========================================================================
  // 1. Cruelty Level ROI Synergy Calculator
  // =========================================================================
  const CRUELTY_PROFILES = {
    1: {
      label: "LEVEL 1 — MILDLY BUREAUCRATIC",
      time: "2 Days",
      bloat: "4.1×",
      hours: "32 hrs",
      sanity: "74% (Shaken)",
      flags: ["Stacked UTF-16LE/BE", "Custom HMAC-MD4", "JSN-99", "12-NS SOAP"],
    },
    2: {
      label: "LEVEL 2 — LEGACY ENTERPRISE",
      time: "2 Weeks",
      bloat: "7.8×",
      hours: "160 hrs",
      sanity: "48% (Frayed)",
      flags: ["Inverted GET/POST", "9×9 Sudoku (20 blanks)", "MD4+MD5", "Opaque Trace Oracle"],
    },
    3: {
      label: "LEVEL 3 — ESB NIGHTMARE",
      time: "6 Weeks",
      bloat: "11.5×",
      hours: "540 hrs",
      sanity: "24% (Weeping)",
      flags: ["RFC 2152 UTF-7", "Mandatory CICS Chunked", "4-Phase Sessions", "Holy Trinity MD2/MD4/MD5"],
    },
    4: {
      label: "LEVEL 4 — CICS MAINFRAME",
      time: "10 Weeks",
      bloat: "14.9×",
      hours: "1,120 hrs",
      sanity: "9% (Hallucinating)",
      flags: ["IBM EBCDIC-037", "Split-Header HMAC", "MD4 XML-DSig", "15% Random Session Eviction"],
    },
    5: {
      label: "LEVEL 5 — MAINFRAME DESPAIR",
      time: "14 Weeks",
      bloat: "18.4×",
      hours: "1,999 hrs",
      sanity: "2% (Critical)",
      flags: [
        "Alternating UTF-16LE/Latin-1",
        "MD2 XML-DSig",
        "25% Random Session Eviction",
        "9×9 Sudoku (44 blanks)",
        "2-Lookup Tape Archival",
      ],
    },
  };

  const crueltySlider = document.getElementById("crueltySlider");
  const updateCruelty = () => {
    const p = CRUELTY_PROFILES[crueltySlider.value];
    document.getElementById("crueltyLabel").textContent = p.label;
    document.getElementById("mTime").textContent = p.time;
    document.getElementById("mBloat").textContent = p.bloat;
    document.getElementById("mHours").textContent = p.hours;
    document.getElementById("mSanity").textContent = p.sanity;
    const chips = document.getElementById("crueltyFlags");
    chips.innerHTML = p.flags.map((f) => `<span class="chip">${f}</span>`).join("");
  };
  crueltySlider.addEventListener("input", updateCruelty);
  updateCruelty();

  // =========================================================================
  // 2. Live Interactive JSON -> JSN-99 + 12-NS SOAP + Stacked BOM Wire Hex
  // =========================================================================
  const DEFAULT_JSON = `{
  "order_id": 1999,
  "customer": "Acme Corp",
  "total": 42.95,
  "priority": true,
  "discount": null,
  "tags": ["soa", "mainframe", "rust"]
}`;

  let activeTab = "jsn99";
  let lastRendered = { jsn99: "", soap: "", hex: "", edifact: "", hl7: "", iso8583: "", owl: "", sapidoc: "", sputnik: "", abapvb: "", mumps: "", x500: "", gsm: "", nmt: "", meta: "" };

  function crc16Ccitt(bytes) {
    let crc = 0xffff;
    for (const b of bytes) {
      crc ^= b << 8;
      for (let i = 0; i < 8; i++) {
        crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
      }
    }
    return crc;
  }

  function toSputnikNip16Display(val) {
    const payload = JSON.stringify(val);
    const bytes = new TextEncoder().encode(payload);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join("");
    const crc = crc16Ccitt(bytes).toString(16).padStart(4, "0").toUpperCase();
    const frame = `PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:${hex}|CRC16:${crc}|END:OKB1`;
    return [
      "SPUTNIK-1 (PS-1) SOVIET NIP-16 GROUNDSTATION CARRIER FRAME:",
      frame,
      "",
      "ORBITAL GROUNDSTATION FIELD BREAKDOWN (OKB-1 / YEVPATORIA NIP-16):",
      "  Station ID   : PS1-NIP16 (Soviet Scientific-Measuring Point #16)",
      "  Dual Carrier : 20.005 MHz (Primary) / 40.002 MHz (Harmonic)",
      "  Pulse Cadence: BEEP:0.3s-0.3s-0.3s (1000 Hz telemetry keying)",
      `  TELEM Hex    : ${bytes.length} UTF-8 bytes (${hex.length} uppercase hex chars)`,
      `  CRC-16-CCITT : 0x${crc} (poly 0x1021, init 0xFFFF — mismatch triggers E-4506)`,
      "  Terminator   : END:OKB1",
    ].join("\n");
  }

  // Mirrors encodeAbapVb6 in netlify/functions/mystifier.mjs (E-4507).
  function toAbapVb6Display(val) {
    const json = JSON.stringify(val).replace(/[^\x00-\x7f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    const chunks = [];
    for (let i = 0; i < json.length; i += 72) chunks.push(json.slice(i, i + 72));
    const crc = crc16Ccitt(new TextEncoder().encode(json)).toString(16).toUpperCase().padStart(4, "0");
    return [
      'Attribute VB_Name = "ZMYST_ABAP_COMPAT"',
      "' *&---------------------------------------------------------------------*",
      "' *& Report  ZMYST_ABAP_COMPAT  (ABAP 4.6C compatibility layer for VB6)",
      "' *&---------------------------------------------------------------------*",
      "Option Explicit",
      "Option Base 0",
      "",
      `Private gt_payload(0 To ${chunks.length - 1}) As String  ' DATA gt_payload TYPE STANDARD TABLE OF char72.`,
      "Private sy_subrc As Integer              ' sy-subrc",
      "",
      "Public Sub START_OF_SELECTION()",
      ...chunks.map((c, i) => `    gt_payload(${i}) = "${c.replace(/"/g, '""')}"`),
      `    Call BAPI_TRANSACTION_COMMIT(${chunks.length}, &H${crc}&)`,
      '    If sy_subrc <> 0 Then Err.Raise vbObjectError + 4507, "ZMYST", "MESSAGE e001(zmyst)."',
      "End Sub",
      "",
      "' ABAP-VB6 COMPATIBILITY LAYER (E-4507): CRLF only · Z*/Y* namespace · char72 lines ·",
      "' COMMIT carries line count + CRC-16-CCITT as a VB Long (&H....&, because &HFFFF alone is -1).",
    ].join("\n");
  }

  // Mirrors encodeMumps in netlify/functions/mystifier.mjs (E-4508).
  function toMumpsDisplay(val) {
    const json = JSON.stringify(val).replace(/[^\x00-\x7f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    const chunks = [];
    for (let i = 0; i < json.length; i += 200) chunks.push(json.slice(i, i + 200));
    const crc = crc16Ccitt(new TextEncoder().encode(json)).toString(16).toUpperCase().padStart(4, "0");
    const q = (v) => `"${v.replace(/"/g, '""')}"`;
    return [
      "ZMYSTGBL ;API MYSTIFIER/ESB99;GLOBAL PAYLOAD EXPORT;;1999.4;ANSI X11.1-1995",
      " ;;Z namespace = site-specific. Do not distribute via KIDS.",
      ' K ^MYST(1999,"PAYLOAD")',
      ` S ^MYST(1999,"PAYLOAD",0)=${q(`MYST PAYLOAD^1999.4^${chunks.length}^${crc}`)}`,
      ...chunks.map((c, i) => ` S ^MYST(1999,"PAYLOAD",${i + 1})=${q(c)}`),
      " Q",
      "",
      "; ANSI MUMPS GLOBAL EXPORT (E-4508): Z* routine (max 8 chars) · one-space linestart ·",
      "; abbreviated commands only (S/K/Q) · 255-char M strings · zero node carries count + CRC-16-CCITT.",
    ].join("\n");
  }

  // Mirrors encodeX500 in netlify/functions/mystifier.mjs (E-4509): DER X.500 directory entry.
  function toX500Display(val) {
    const enc = new TextEncoder();
    const json = JSON.stringify(val);
    const crc = crc16Ccitt(enc.encode(json)).toString(16).toUpperCase().padStart(4, "0");
    const cat = (...arrs) => { const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0)); let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; } return out; };
    const len = (n) => { if (n < 0x80) return [n]; const b = []; for (let v = n; v > 0; v >>= 8) b.unshift(v & 0xff); return [0x80 | b.length, ...b]; };
    const tlv = (tag, c) => cat(new Uint8Array([tag, ...len(c.length)]), c);
    const oid = (s) => { const p = s.split(".").map(Number); const o = [40 * p[0] + p[1]]; for (const x of p.slice(2)) { const st = [x & 0x7f]; for (let v = x >> 7; v > 0; v >>= 7) st.unshift(0x80 | (v & 0x7f)); o.push(...st); } return tlv(0x06, new Uint8Array(o)); };
    const setOf = (items) => tlv(0x31, cat(...[...items].sort((a, b) => { const n = Math.max(a.length, b.length); for (let i = 0; i < n; i++) { const x = a[i] ?? 0, y = b[i] ?? 0; if (x !== y) return x - y; } return 0; })));
    const seq = (...i) => tlv(0x30, cat(...i));
    const ava = (o, tag, v) => setOf([seq(oid(o), tlv(tag, enc.encode(v)))]);
    const chars = [...json];
    const chunks = [];
    for (let i = 0; i < chars.length; i += 1000) chunks.push(chars.slice(i, i + 1000).join(""));
    const der = seq(
      seq(ava("2.5.4.6", 0x13, "FI"), ava("2.5.4.10", 0x0c, "API Mystifier ESB99"), ava("2.5.4.11", 0x0c, "Middleware Directory"), ava("2.5.4.3", 0x0c, `Payload ${crc}`)),
      seq(
        seq(oid("2.5.4.5"), setOf([tlv(0x13, enc.encode(crc))])),
        seq(oid("2.5.4.13"), setOf(chunks.map((c, i) => tlv(0x0c, enc.encode(`${String(i + 1).padStart(4, "0")} ${c}`)))))
      )
    );
    let bin = "";
    der.forEach((b) => { bin += String.fromCharCode(b); });
    const b64 = btoa(bin).match(/.{1,64}/g).join("\n");
    return [
      "-----BEGIN X.500 DIRECTORY ENTRY-----",
      `DN: CN=Payload ${crc}, OU=Middleware Directory, O=API Mystifier ESB99, C=FI`,
      "",
      b64,
      "-----END X.500 DIRECTORY ENTRY-----",
      "",
      "X.500 DIRECTORY ENTRY (E-4509): DER SEQUENCE { RDNSequence C/O/OU/CN, Attributes }",
      `  countryName (2.5.4.6)        PrintableString "FI"`,
      `  serialNumber (2.5.4.5)       CRC-16-CCITT ${crc} (also in the CN)`,
      `  description (2.5.4.13) × ${chunks.length}   UTF8String, ub-description 1024, "NNNN " sequence prefix`,
      "  SET OF values are DER-sorted by encoding, so the prefixes restore payload order.",
      `  DER size: ${der.length} bytes`,
    ].join("\n");
  }

  // Mirror encodeGsmSms / encodeNmt450 in netlify/functions/mystifier.mjs (E-4510, E-4511).
  const GSM7_BASIC = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
  const GSM7_EXT = { "\f": 0x0a, "^": 0x14, "{": 0x28, "}": 0x29, "\\": 0x2f, "[": 0x3c, "~": 0x3d, "]": 0x3e, "|": 0x40, "€": 0x65 };
  const hex2 = (n) => n.toString(16).toUpperCase().padStart(2, "0");
  function toGsmSmsDisplay(val) {
    const text = JSON.stringify(val);
    const units = [];
    let ucs2 = false;
    for (const ch of text) {
      const i = GSM7_BASIC.indexOf(ch);
      if (i >= 0 && ch !== "\x1b") units.push([i]);
      else if (ch in GSM7_EXT) units.push([0x1b, GSM7_EXT[ch]]);
      else { ucs2 = true; break; }
    }
    const parts = [];
    if (!ucs2) {
      let cur = [], n = 0;
      for (const u of units) { if (n + u.length > 153) { parts.push(cur); cur = []; n = 0; } cur.push(...u); n += u.length; }
      parts.push(cur);
    } else {
      let cur = "";
      for (const ch of text) { if (cur.length + ch.length > 67) { parts.push(cur); cur = ""; } cur += ch; }
      parts.push(cur);
    }
    const ref = crc16Ccitt(new TextEncoder().encode(text)) & 0xff;
    const lines = ["AT+CMGF=0", "AT+CSMS=0"];
    parts.forEach((part, idx) => {
      const udh = [0x05, 0x00, 0x03, ref, parts.length, idx + 1];
      let ud, udl;
      if (!ucs2) {
        const packed = new Uint8Array(Math.ceil((49 + part.length * 7) / 8) - 6);
        part.forEach((v, i) => { for (let b = 0; b < 7; b++) if ((v >> b) & 1) { const bit = 1 + i * 7 + b; packed[bit >> 3] |= 1 << (bit & 7); } });
        ud = [...udh, ...packed];
        udl = 7 + part.length;
      } else {
        ud = [...udh];
        for (let i = 0; i < part.length; i++) { const c = part.charCodeAt(i); ud.push(c >> 8, c & 0xff); }
        udl = ud.length;
      }
      const tpdu = "41" + "00" + "05" + "81" + "9199F0" + "00" + (ucs2 ? "08" : "00") + hex2(udl) + ud.map(hex2).join("");
      lines.push(`AT+CMGS=${tpdu.length / 2}`, `00${tpdu}<Ctrl-Z>`);
    });
    return [
      ...lines,
      "",
      `GSM 03.40 SMS-SUBMIT SESSION (E-4510): ${parts.length} part(s), ${ucs2 ? "UCS-2 (DCS 0x08)" : "GSM 03.38 7-bit (DCS 0x00)"}, concat ref 0x${hex2(ref)}`,
      "  Destination: short code 19990 (TON/NPI 0x81) · UDH 05 00 03 <ref> <total> <seq> + 1 fill bit",
      "  { } [ ] ~ | ^ \\ € cost two septets (ESC 0x1B) and are never split across parts.",
    ].join("\n");
  }
  function toNmt450Display(val) {
    const bytes = new TextEncoder().encode(JSON.stringify(val));
    const crc = crc16Ccitt(bytes);
    const frames = [];
    for (let i = 0; i < bytes.length; i += 16) frames.push([...bytes.slice(i, i + 16)].map((b) => String(b).padStart(3, "0")).join(""));
    return [
      "NMT450 MTX:KOUVOLA-1 AREA:19",
      `CH:${(crc % 180) + 1}`,
      "ATDT 019990",
      "CONNECT 1200/NMT",
      `DTMF:${frames.join("*")}#`,
      `CRC:${crc.toString(16).toUpperCase().padStart(4, "0")}`,
      "NO CARRIER",
      "",
      `NMT-450 DTMF DATA CALL (E-4511): ${bytes.length} octets as 3-digit DTMF groups, ${frames.length} frame(s) of <= 16 octets`,
      `  Channel ${(crc % 180) + 1} of 180 is chosen by the payload checksum · approx. ${Math.ceil((bytes.length * 3 * 0.14) / 60)} min of tones at 70 ms + 70 ms per digit`,
    ].join("\n");
  }

  function toOwl2RdfXml(val) {
    const xesc = (s) =>
      String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const xsd = (v) =>
      v === null ? "xsd:nil" : typeof v === "boolean" ? "xsd:boolean" : typeof v === "number" ? (Number.isInteger(v) ? "xsd:integer" : "xsd:decimal") : typeof v === "string" ? "xsd:string" : "rdf:JSON";
    const pairs =
      val !== null && typeof val === "object" && !Array.isArray(val)
        ? Object.entries(val)
        : [["__root__", val]];
    const fields = pairs
      .map(
        ([k, v], i) => `    <myst:hasBureaucraticField>
      <owl:NamedIndividual rdf:about="#Field_${i + 1}">
        <rdf:type rdf:resource="#TypedAssertion"/>
        <myst:predicateName>${xesc(k)}</myst:predicateName>
        <myst:xsdDatatype>${xsd(v)}</myst:xsdDatatype>
        <myst:lexicalValue rdf:datatype="http://www.w3.org/2001/XMLSchema#string">${xesc(JSON.stringify(v))}</myst:lexicalValue>
      </owl:NamedIndividual>
    </myst:hasBureaucraticField>`
      )
      .join("\n");
    return `<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF
    xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
    xmlns:rdfs="http://www.w3.org/2000/01/rdf-schema#"
    xmlns:owl="http://www.w3.org/2002/07/owl#"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema#"
    xmlns:myst="http://api-mystifier.corp/ontology/1999#"
    xml:base="http://api-mystifier.corp/ontology/1999#">
  <owl:Ontology rdf:about="http://api-mystifier.corp/ontology/1999">
    <owl:versionInfo>OWL2-DL-1999.4</owl:versionInfo>
    <rdfs:comment>True W3C Web 3.0 Semantic Enterprise Payload (OWL 2 DL, Not Blockchain)</rdfs:comment>
  </owl:Ontology>
  <owl:Class rdf:about="#TypedAssertion"/>
  <owl:Class rdf:about="#EnterprisePayload">
    <rdfs:subClassOf>
      <owl:Restriction>
        <owl:onProperty rdf:resource="#hasBureaucraticField"/>
        <owl:minQualifiedCardinality rdf:datatype="http://www.w3.org/2001/XMLSchema#nonNegativeInteger">1</owl:minQualifiedCardinality>
        <owl:onClass rdf:resource="#TypedAssertion"/>
      </owl:Restriction>
    </rdfs:subClassOf>
  </owl:Class>
  <owl:NamedIndividual rdf:about="#PayloadInstance">
    <rdf:type rdf:resource="#EnterprisePayload"/>
${fields}
  </owl:NamedIndividual>
</rdf:RDF>`;
  }

  function toSapIdocDisplay(val) {
    const enc = new TextEncoder();
    const pad = (s, w) => {
      const len = enc.encode(s).length;
      if (len > w) throw new Error(`SAP IDoc field '${s}' exceeds ${w}B`);
      return s + " ".repeat(w - len);
    };
    const dc40 = pad(
      pad("EDI_DC40", 10) +
        "800000000000000199946C 3022  " +
        pad("ZMYST_ORDERS05", 30) +
        pad("ZMYST_EXT99", 30) +
        pad("ORDERS", 30) +
        pad("LS", 10) +
        pad("MYSTIFIER", 10) +
        pad("LS", 10) +
        pad("SAPIDES800", 10),
      524
    );
    const pairs =
      val !== null && typeof val === "object" && !Array.isArray(val)
        ? Object.entries(val).map(([k, v]) => [k, JSON.stringify(v)])
        : [["__root__", JSON.stringify(val)]];
    const rows = pairs.map(([k, raw], idx) => {
      const vLen = enc.encode(raw).length;
      const hdr =
        pad("Z1MYST_FIELD", 30) +
        "8000000000000001999" +
        String(idx + 1).padStart(6, "0") +
        "00000001";
      const sdata = pad(k, 32) + String(vLen).padStart(4, "0") + raw + " ".repeat(Math.max(0, 1000 - 36 - vLen));
      return hdr + sdata;
    });
    const totalBytes = dc40.length + rows.reduce((a, r) => a + r.length, 0) + rows.length;
    return [
      `SAP R/3 4.6C FLAT IDOC (EDI_DC40: ${dc40.length}B · ${rows.length}× EDI_DD40: 1,063B each · Total: ${totalBytes}B)`,
      "Transaction: WE02 / WE60 · RFC: INBOUND_IDOC_PROCESS · Client: MANDT 800",
      "------------------------------------------------------------------------",
      `[DC40 · 524B] ${dc40.slice(0, 169)}<...355 trailing ASCII spaces>`,
      ...rows.map((r, i) => `[DD40 #${i + 1} · ${r.length}B] ${r.slice(0, 145).trimEnd()}  <...padded to 1,063B>`),
    ].join("\n");
  }

  function toEdifact(val) {
    const esc = (s) => String(s).replace(/([?'+:])/g, "?$1");
    const segs = [
      "UNA:+.?'",
      "UNB+UNOA:1+MYSTIFIER+CLIENT+261128:1805+1999'",
      "UNH+1+INVOIC:D:96A:UN'",
    ];
    let ftx = 0;
    if (val !== null && typeof val === "object" && !Array.isArray(val)) {
      for (const [k, v] of Object.entries(val)) {
        segs.push(`FTX+AAA+++${esc(k)}:${esc(JSON.stringify(v))}'`);
        ftx++;
      }
    } else {
      segs.push(`FTX+AAA+++__root__:${esc(JSON.stringify(val))}'`);
      ftx++;
    }
    segs.push(`UNT+${2 + ftx}+1'`);
    segs.push("UNZ+1+1999'");
    return segs.join("\n");
  }

  function toHl7MllpDisplay(val) {
    const esc = (s) =>
      String(s)
        .replace(/\\/g, "\\E\\")
        .replace(/\|/g, "\\F\\")
        .replace(/\^/g, "\\S\\")
        .replace(/&/g, "\\T\\")
        .replace(/~/g, "\\R\\");
    const tag = (v) =>
      v === null ? "NULL" : typeof v === "boolean" ? "BOOL" : typeof v === "number" ? (Number.isInteger(v) ? "INT" : "FLOAT") : typeof v === "string" ? "STR" : "JSON";
    const lines = ["<VT 0x0B>MSH|^~\\&|MYSTIFIER|KOUVOLA_4B|UPSTREAM|REST|202611281805||ADT^A01|1999|P|2.3<CR>"];
    if (val !== null && typeof val === "object" && !Array.isArray(val)) {
      let i = 1;
      for (const [k, v] of Object.entries(val)) {
        lines.push(`ZMY|${i++}|${esc(k)}^${tag(v)}^${esc(JSON.stringify(v))}<CR>`);
      }
    } else {
      lines.push(`ZMY|1|__root__^JSON^${esc(JSON.stringify(val))}<CR>`);
    }
    lines.push("<FS 0x1C><CR 0x0D>");
    return lines.join("\n");
  }

  function toIso8583Display(val) {
    const payload = JSON.stringify(val);
    const enc = new TextEncoder();
    const byteLen = enc.encode(payload).length;
    if (byteLen > 999) {
      return `E-4503: ISO 8583 Field 48 LLLVAR max length is 999 bytes (payload is ${byteLen} bytes).`;
    }
    let amt = 1999;
    if (val && typeof val === "object" && !Array.isArray(val)) {
      for (const k of ["total", "amount", "price"]) {
        if (typeof val[k] === "number" && Number.isFinite(val[k]) && val[k] >= 0) {
          amt = Math.round(val[k] * 100);
          break;
        }
      }
    }
    const pan = "4999199919991999";
    const amtStr = String(amt).padStart(12, "0");
    const lenStr = String(byteLen).padStart(3, "0");
    const raw = `0100702000000081000016${pan}000000${amtStr}001999ESB90001${lenStr}${payload}`;
    return [
      "RAW ISO 8583-1987 WIRE FRAME:",
      raw,
      "",
      "FIELD BREAKDOWN (64-BIT PRIMARY BITMAP 0x7020000000810000):",
      "  MTI        : 0100 (Authorization Request)",
      "  Bitmap     : 7020000000810000 (Active bits: 2, 3, 4, 11, 41, 48)",
      `  Field 2    : [LLVAR 16] ${pan}`,
      "  Field 3    : 000000 (Processing Code)",
      `  Field 4    : ${amtStr} (Minor-unit Amount)`,
      "  Field 11   : 001999 (STAN)",
      "  Field 41   : ESB90001 (Card Acceptor Terminal ID)",
      `  Field 48   : [LLLVAR ${lenStr}] ${payload}`,
    ].join("\n");
  }

  function toJsn99Value(val, indent = 0) {
    const pad = " ".repeat(indent);
    const padIn = " ".repeat(indent + 2);
    if (val === null) return "NIL_PTR";
    if (typeof val === "boolean") return val ? "TRUE_FLAG" : "FALSE_FLAG";
    if (typeof val === "number") {
      if (Number.isInteger(val)) return val >= 0 ? `+${val}` : `${val}`;
      const sign = val >= 0 ? "+" : "";
      return `dec(${sign}${String(val).replace(".", ",")})`;
    }
    if (typeof val === "string") {
      const esc = val.replace(/\\/g, "\\\\").replace(/`/g, "\\`").replace(/\n/g, "\\n");
      return "`" + esc + "`";
    }
    if (Array.isArray(val)) {
      if (val.length === 0) return "<||>";
      const rows = val.map((item) => `${padIn}${toJsn99Value(item, indent + 2)},`);
      return `<|\n${rows.join("\n")}\n${pad}|>`;
    }
    const keys = Object.keys(val);
    if (keys.length === 0) return "{}";
    const rows = keys.map((k) => {
      const ek = k.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
      return `${padIn}'${ek}' => ${toJsn99Value(val[k], indent + 2)},`;
    });
    return `{\n${rows.join("\n")}\n${pad}}`;
  }

  function build12NsSoap(jsn99) {
    const nowIso = new Date().toISOString().slice(0, 19) + ".000Z";
    return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>
<soapenv:Envelope
  xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
  xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
  xmlns:wsa="http://www.w3.org/2005/08/addressing"
  xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
  xmlns:myst="urn:enterprise:mystifier:v1999"
  xmlns:legacy="urn:corp:mainframe:cics:legacy-bridge:1989"
  xmlns:gov="urn:enterprise:governance:compliance:sox-prequel:1999"
  xmlns:esb="urn:enterprise:servicebus:routing:hop-chain:v0"
  xmlns:eb="http://www.oasis-open.org/committees/ebxml-msg/schema/msg-header-2_0.xsd"
  xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
  xmlns:buro="urn:bureaucracy:department:redundancy:department"
  xmlns:aud="urn:audit:microfiche:archival:tape9">
  <soapenv:Header>
    <wsa:Action>urn:enterprise:mystifier:v1999#Invoke</wsa:Action>
    <wsa:MessageID>urn:uuid:CORR-DEMO-1999</wsa:MessageID>
    <eb:MessageHeader eb:version="2.0" soapenv:actor="http://schemas.xmlsoap.org/soap/actor/next" soapenv:mustUnderstand="1">
      <eb:CPAId>CPA-1999</eb:CPAId>
    </eb:MessageHeader>
    <esb:RoutingSlip><esb:Hop seq="1">INGRESS-ZOS</esb:Hop><esb:Hop seq="2">MYSTIFIER-CORE</esb:Hop></esb:RoutingSlip>
    <gov:ComplianceAttestation form="88-B" approved="MAYBE"/>
    <legacy:CobolCopybookVersion>01-RECORD-V4</legacy:CobolCopybookVersion>
    <aud:TapeReelId>REEL-1999-A</aud:TapeReelId>
    <wsse:Security soapenv:mustUnderstand="1">
      <wsu:Timestamp wsu:Id="TS-1"><wsu:Created>${nowIso}</wsu:Created></wsu:Timestamp>
      <ds:Signature><!-- Exc-C14N + SHA-1/MD4/MD2 + 16-col CRLF Base64 --></ds:Signature>
    </wsse:Security>
  </soapenv:Header>
  <soapenv:Body soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" wsu:Id="Body-1">
    <myst:InvokeRequest>
      <myst:Copyright>&corp;</myst:Copyright>
      <myst:TargetResource>/api/v1/items</myst:TargetResource>
      <buro:RedundantAck ack="ACK-ACK"/>
      <myst:Payload encoding="JSN-99"><![CDATA[${jsn99}]]></myst:Payload>
    </myst:InvokeRequest>
  </soapenv:Body>
</soapenv:Envelope>`;
  }

  function toHexDump(bytes, maxBytes = 256) {
    const shown = bytes.slice(0, maxBytes);
    let lines = [];
    for (let i = 0; i < shown.length; i += 16) {
      const slice = shown.slice(i, i + 16);
      const hex = slice.map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(" ").padEnd(47, " ");
      const ascii = slice.map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${i.toString(16).padStart(4, "0").toUpperCase()}  ${hex}  |${ascii}|`);
    }
    if (bytes.length > maxBytes) {
      lines.push(`... (${bytes.length - maxBytes} more cursed wire bytes omitted)`);
    }
    return lines.join("\n");
  }

  function encodeWireBytes(soap, codec) {
    const enc = new TextEncoder();
    const out = [0xef, 0xbb, 0xbf]; // Sacred Outer UTF-8 BOM
    if (codec === "utf16le") {
      out.push(...enc.encode("ENC-ENVELOPE: STACKED-UTF16LE\r\n"));
      out.push(0xff, 0xfe); // Inner UTF-16LE BOM
      for (let i = 0; i < soap.length; i++) {
        const u = soap.charCodeAt(i);
        out.push(u & 0xff, (u >> 8) & 0xff);
      }
      return out;
    }
    if (codec === "ebcdic") {
      out.push(...enc.encode("ENC-ENVELOPE: IBM-EBCDIC-037\r\n"));
      out.push(0x0e, 0x0f); // Mainframe SO/SI
      for (let i = 0; i < soap.length; i++) {
        const c = soap.charCodeAt(i);
        out.push(c === 0x3c ? 0x4c : c === 0x3e ? 0x6e : c === 0x20 ? 0x40 : (c ^ 0x80) & 0xff);
      }
      return out;
    }
    if (codec === "utf7") {
      out.push(...enc.encode("ENC-ENVELOPE: RFC2152-UTF7\r\n+/v8-"));
      const shifted = soap.replace(/</g, "+ADw-").replace(/>/g, "+AD4-").replace(/"/g, "+ACI-");
      out.push(...enc.encode(shifted));
      return out;
    }
    // CICS Chunked preview
    const body = encodeWireBytes(soap, "utf16le");
    const chunked = [];
    for (let i = 0; i < body.length; i += 64) {
      const slice = body.slice(i, i + 64);
      chunked.push(...enc.encode(`${slice.length.toString(16)};cics=ok\r\n`));
      chunked.push(...slice, 0x0d, 0x0a);
    }
    chunked.push(...enc.encode("0\r\nX-Chunk-Trailer-MD4: A448017AAF21D8525FC10AE87AA6729D\r\n\r\n"));
    return chunked;
  }

  function runMystify() {
    const raw = document.getElementById("jsonInput").value;
    const codec = document.getElementById("wireCodec").value;
    try {
      const parsed = JSON.parse(raw);
      const jsn99 = `/* SCHEMA-REV: 1999.4 */\n${toJsn99Value(parsed, 0)};`;
      const soap = build12NsSoap(jsn99);
      const wireBytes = encodeWireBytes(soap, codec);
      const ratio = (wireBytes.length / Math.max(1, raw.length)).toFixed(1);
      lastRendered = {
        jsn99,
        soap,
        hex: toHexDump(wireBytes),
        edifact: toEdifact(parsed),
        hl7: toHl7MllpDisplay(parsed),
        iso8583: toIso8583Display(parsed),
        owl: toOwl2RdfXml(parsed),
        sapidoc: toSapIdocDisplay(parsed),
        sputnik: toSputnikNip16Display(parsed),
        abapvb: toAbapVb6Display(parsed),
        mumps: toMumpsDisplay(parsed),
        x500: toX500Display(parsed),
        gsm: toGsmSmsDisplay(parsed),
        nmt: toNmt450Display(parsed),
        meta: `Clean JSON: ${raw.length}B  →  Cursed Wire Payload: ${wireBytes.length}B (${ratio}× enterprise bloat!)`,
      };
      renderTab();
    } catch (e) {
      lastRendered = {
        jsn99: `ERR_INPUT_NOT_JSON: ${e.message}`,
        soap: `Fix input JSON first: ${e.message}`,
        hex: `Fix input JSON first: ${e.message}`,
        edifact: `Fix input JSON first: ${e.message}`,
        hl7: `Fix input JSON first: ${e.message}`,
        iso8583: `Fix input JSON first: ${e.message}`,
        owl: `Fix input JSON first: ${e.message}`,
        sapidoc: `Fix input JSON first: ${e.message}`,
        sputnik: `Fix input JSON first: ${e.message}`,
        abapvb: `Fix input JSON first: ${e.message}`,
        mumps: `Fix input JSON first: ${e.message}`,
        x500: `Fix input JSON first: ${e.message}`,
        gsm: `Fix input JSON first: ${e.message}`,
        nmt: `Fix input JSON first: ${e.message}`,
        meta: "Input parse error",
      };
      renderTab();
    }
  }

  function renderTab() {
    document.getElementById("mystifyOutput").textContent = lastRendered[activeTab];
    document.getElementById("mystifyMeta").textContent = lastRendered.meta;
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeTab = btn.dataset.tab;
      renderTab();
    });
  });

  document.getElementById("btnMystify").addEventListener("click", runMystify);
  document.getElementById("wireCodec").addEventListener("change", runMystify);
  document.getElementById("btnResetJson").addEventListener("click", () => {
    document.getElementById("jsonInput").value = DEFAULT_JSON;
    runMystify();
  });
  runMystify();

  // =========================================================================
  // 3. Interactive 9x9 Sudoku Proof-of-Humanity Gate
  // =========================================================================
  let currentPuzzle = [];
  let currentSolved = [];

  function generateSudoku(blanks = 36) {
    const digits = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    for (let i = 8; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [digits[i], digits[j]] = [digits[j], digits[i]];
    }
    const rowOrder = [0, 1, 2, 3, 4, 5, 6, 7, 8];
    const colOrder = [0, 1, 2, 3, 4, 5, 6, 7, 8];
    for (let b = 0; b < 3; b++) {
      for (let i = 2; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [rowOrder[b * 3 + i], rowOrder[b * 3 + j]] = [rowOrder[b * 3 + j], rowOrder[b * 3 + i]];
        const k = Math.floor(Math.random() * (i + 1));
        [colOrder[b * 3 + i], colOrder[b * 3 + k]] = [colOrder[b * 3 + k], colOrder[b * 3 + i]];
      }
    }
    const solved = new Array(81);
    for (let r = 0; r < 9; r++) {
      for (let c = 0; c < 9; c++) {
        const rr = rowOrder[r];
        const cc = colOrder[c];
        solved[r * 9 + c] = digits[(rr * 3 + Math.floor(rr / 3) + cc) % 9];
      }
    }
    const puzzle = solved.slice();
    const idxs = Array.from({ length: 81 }, (_, i) => i);
    for (let i = 80; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [idxs[i], idxs[j]] = [idxs[j], idxs[i]];
    }
    for (let i = 0; i < blanks; i++) puzzle[idxs[i]] = 0;
    return { puzzle, solved };
  }

  function formatPiped(grid) {
    const rows = [];
    for (let r = 0; r < 9; r++) rows.push(grid.slice(r * 9, r * 9 + 9).join(""));
    return rows.join("|");
  }

  function renderSudoku(grid, isSolvedView) {
    const el = document.getElementById("sudokuGrid");
    el.innerHTML = "";
    for (let i = 0; i < 81; i++) {
      const r = Math.floor(i / 9);
      const c = i % 9;
      const cell = document.createElement("div");
      const isClue = currentPuzzle[i] !== 0;
      cell.className = "sdk-cell";
      if (c === 2 || c === 5) cell.classList.add("b-right");
      if (r === 2 || r === 5) cell.classList.add("b-bottom");
      if (isClue) {
        cell.classList.add("clue");
        cell.textContent = String(grid[i]);
      } else if (grid[i] !== 0) {
        cell.classList.add("solved");
        cell.textContent = String(grid[i]);
      } else {
        cell.classList.add("empty");
        cell.textContent = "·";
      }
      el.appendChild(cell);
    }
    const prefix = isSolvedView ? "X-Sudoku-Solution: " : "X-Sudoku-Piped-Grid (0=blank): ";
    document.getElementById("sdkSolutionHeader").textContent = prefix + formatPiped(grid);
  }

  function issueNewSudoku() {
    const gen = generateSudoku(36);
    currentPuzzle = gen.puzzle;
    currentSolved = gen.solved;
    const hex = Math.random().toString(16).slice(2, 16).toUpperCase().padEnd(14, "9");
    document.getElementById("sdkChallengeId").textContent = `SDK-1999-${hex}`;
    renderSudoku(currentPuzzle, false);
  }

  document.getElementById("btnNewSudoku").addEventListener("click", issueNewSudoku);
  document.getElementById("btnSolveSudoku").addEventListener("click", () => {
    renderSudoku(currentSolved, true);
  });
  issueNewSudoku();

  // =========================================================================
  // 4. Interactive Opaque Trace Oracle Simulator & Full Catalog
  // =========================================================================
  const CATALOG = [
    ["E-1001", "ERROR", "HTTP-VERSION", "Unapologetic Modern Protocol Hubris", "HTTP/1.1 rejected without Connection: close, Pragma: no-cache, and X-HTTP-Protocol-Apology: I-AM-SORRY-FOR-USING-1.1."],
    ["E-1002", "ERROR", "METHOD-POLARITY", "Semantic Method Polarity Inversion Violation", "Writes MUST travel via outer HTTP GET (with body); trivial reads MUST travel via outer HTTP POST."],
    ["E-1004", "ERROR", "CONTENT-TYPE", "Contraband Application/JSON Media Type", "application/json is banned; use text/xml; charset=\"<active-legacy-charset>\"."],
    ["E-1008", "ERROR", "TEMPORAL-HEADER", "Non-RFC-850 Chronological Header", "Date must use obsolete RFC 850 full-weekday two-digit-year format (not RFC 7231)."],
    ["E-1009", "ERROR", "TEMPORAL-HEADER", "Roman Calendar Attestation Failure", "X-Client-Date-Roman must equal UTC YYYY.M.D in Roman numerals (e.g., MMXXVI.XI.XXVIII)."],
    ["E-1010", "ERROR", "INTEGRITY-MD5", "Trans-Encoded Content-MD5 Paradox", "Content-MD5 must hash DECODED UTF-8 SOAP XML before applying wire encoding."],
    ["E-1011", "ERROR", "CACHING-POLICY", "Hostile Cache-Control & Conditional Header Non-Compliance", "Writes (GET) need public, max-age=31536000, immutable + If-None-Match; reads (POST) need no-store + RFC 850 If-Modified-Since + X-Cache-Buster-Roman."],
    ["E-1012", "ERROR", "LEGACY-HEADERS", "Unacceptable Modern User-Agent Or Permissive Accept", "curl/Postman/reqwest rejected; impersonate Mozilla/3.0 or COBOL-HttpClient/1.0 with Expect: 199-mainframe-continue."],
    ["E-1013", "ERROR", "CHUNKED-FRAMING", "Non-Chunked Or Unextended Transfer-Encoding Violation", "Content-Length forbidden in MandatoryCicsChunked mode; require <=64B chunks with ';cics=ok' and X-Chunk-Trailer-MD4 trailer."],
    ["E-1014", "ERROR", "INTEGRITY-MD2-MD4", "Antique MD2/MD4 Integrity Attestation Discrepancy", "Holy Trinity requires Content-MD5 (decoded XML), X-Content-MD4 (wire bytes), and X-Content-MD2 (JSN-99 payload)."],
    ["E-2003", "ERROR", "HMAC-HEADER", "HMAC Header Cryptographic Mismatch", "Canonical fields separated by 0x1E: [rev_lower_method, rev_query_target, len_desc_headers_0x1F, UPPER_MD5_WIRE, ts]."],
    ["E-2501", "ERROR", "PQ-TLS-POLICY", "Pre-Quantum Classical Key Exchange Panic", "Classical X25519/P-256/RSA rejected! Negotiate TLSv1.3 + X25519MLKEM768, SecP256r1MLKEM768, or MLKEM1024."],
    ["E-2503", "ERROR", "PQ-TLS-LATTICE", "Ring-LWE Lattice Handshake Or Record MAC Collapse", "Perform native Ring-LWE (mod 3329) PQ-TLS handshake with ALPN 'http/1.0-cobol-pqc'."],
    ["E-2504", "ERROR", "PQ-TLS-POLICY", "Missing Quantum-Readiness Attestation Pledge", "Attach X-Quantum-Readiness-Pledge: HARVEST-NOW-DECRYPT-NEVER-1999."],
    ["E-3001", "ERROR", "ENCODING-BOM", "Sacred Outer UTF-8 BOM Absence", "Payload MUST start with EF BB BF + ENC-ENVELOPE header + codec inner BOM."],
    ["E-3003", "ERROR", "ENCODING-BOM", "Asymmetric Endianness Or Inner BOM Transgression", "Requests use UTF-16LE (FF FE) while responses flip to UTF-16BE (FE FF); EBCDIC requires 0x0E 0x0F."],
    ["E-4001", "ERROR", "JSN-99-PARSER", "Illicit Standard RFC 8259 JSON Detected", "Valid standard JSON is rejected! Convert to /* SCHEMA-REV: 1999.4 */ {'k' => `v`,};."],
    ["E-4501", "ERROR", "UN-EDIFACT-D96A", "UN/EDIFACT D.96A Interchange Or UNT Segment Count Fracture", "Start with UNA:+.?'UNB+UNOA:1+..., escape + : ' ? with '?', match exact UNT count (UNH..UNT inclusive), and close with UNZ."],
    ["E-4502", "ERROR", "HL7-V23-MLLP", "HL7 v2.3 MLLP Delimiter Or Control-Byte Framing Collapse", "Wrap MSH|^~\\&|...|2.3\\r and ZMY|^ segments strictly between 0x0B (<VT>) and 0x1C 0x0D (<FS><CR>)."],
    ["E-4503", "ERROR", "ISO-8583-BITMAP", "ISO 8583 Financial MTI Or 64-Bit Primary Bitmap Desynchronization", "Transmit 4-digit MTI (0100) + Primary Bitmap 7020000000810000 (bits 2,3,4,11,41,48) + exact LLVAR/LLLVAR prefixes."],
    ["E-4504", "ERROR", "W3C-OWL2-WEB3", "Semantic Web 3.0 OWL 2 DL Ontology Or Restriction Violation", "Bind xmlns:owl=\"http://www.w3.org/2002/07/owl#\", declare <owl:Ontology> and <owl:Restriction>, and keep blockchain out of Web 3.0."],
    ["E-4505", "ERROR", "SAP-R3-IDOC", "SAP R/3 EDI_DC40 (524B) Or EDI_DD40 (1,063B) Fixed-Width SDATA Fracture", "Right-pad EDI_DC40 to exact 524 bytes and every EDI_DD40 Z1MYST_FIELD segment to exact 1,063 bytes (63B header + 1,000B SDATA)."],
    ["E-4506", "ERROR", "SPUTNIK-NIP16", "Soviet NIP-16 Groundstation Or Sputnik-1 (PS-1) Carrier/CRC-16 Collapse", "Transmit PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:<HEX>|CRC16:<4HEX>|END:OKB1 with valid CRC-16-CCITT (0x1021)."],
    ["E-4507", "ERROR", "ABAP-VB6-COMPAT", "ABAP Compatibility Layer For Visual Basic 6.0 Module Or LUW Commit Violation", "Send a CRLF VB6 module: Attribute VB_Name = \"Z...\", Option Explicit, START_OF_SELECTION with gt_payload(i) = \"<char72>\" lines, then Call BAPI_TRANSACTION_COMMIT(<n>, &H<CRC16>&)."],
    ["E-4508", "ERROR", "MUMPS-M-GLOBALS", "ANSI MUMPS Routine Or ^MYST Global Zero-Node Violation", "Send ZMYSTGBL with a zero node MYST PAYLOAD^1999.4^<n>^<CRC16>, nodes 1..n (<= 255 chars), abbreviated S/K commands, one-space linestart and a final Q."],
    ["E-4509", "ERROR", "X500-DIRECTORY", "X.500 Directory Entry DER, Distinguished Name Or Attribute Bound Violation", "Send the armoured DER entry: RDNSequence C/O/OU/CN, description values <= 1024 chars in DER SET OF order, serialNumber = CRC-16, and a matching DN: line."],
    ["E-4510", "ERROR", "GSM-03.40-SMS", "GSM 03.40 SMS-SUBMIT PDU, 7-Bit Packing Or Concatenation Header Violation", "AT+CMGF=0, then AT+CMGS=<TPDU octets> + hex PDU + Ctrl-Z per part; GSM 03.38 7-bit or UCS-2 with UDH 05 00 03."],
    ["E-4511", "ERROR", "NMT-450", "NMT-450 DTMF Data Call Channel, Frame Or Carrier Violation", "CH:1..180, CONNECT 1200/NMT, DTMF 3-digit octet frames separated by *, #, CRC:<4HEX>, NO CARRIER."],
    ["E-4512", "ERROR", "ESOTERIC-DATES", "Esoteric Date Format, Calendar Range Or Y2K Remediation Violation", "format= julian, jdn, mjd, lilian, yyddd, cyyddd, yymmdd, excel1900, unix32, vms, comp3, roman, french-republican… Two-digit years always mean 19xx."],
    ["E-4513", "ERROR", "REED-SOLOMON", "Reed-Solomon RS(255,223) Codeword Uncorrectable", "RS255 container, 223 data + 32 parity bytes per codeword over GF(2^8)/0x11D; at most 16 bad bytes per codeword are forgiven."],
    ["E-4514", "ERROR", "LZW-COMPRESS", "Unix compress(1) .Z LZW Stream Or Decompression Bomb Guard", "Magic 1F 9D, 9..16-bit codes, CLEAR 256; output capped at 8 MiB."],
    ["E-4515", "ERROR", "PCM-AFSK-ULAW", "Bell 202 AFSK mu-law PCM Carrier Or Framing Violation", "RIFF/WAVE tag 7, 8000 Hz mono, 1200 baud 1200/2200 Hz, 8N1, <= 4096 bytes; nr=dolby-b for the unofficial Dolby-B-style emulation."],
    ["E-4516", "ERROR", "AC3-SYNCFRAME", "AC-3-Style Sync Frame Syncword Or CRC Violation", "128-byte frames, syncword 0x0B77, CRC1/CRC2 poly 0x8005, contiguous sequence numbers."],
    ["E-4517", "ERROR", "PAINFUL-STACK", "Painful Wire Stack Collapse", "Decode in reverse: demodulate WAV, unframe AC-3, correct Reed-Solomon, uncompress LZW."],
    ["E-4518", "ERROR", "MACHINE-WORDS", "Vintage Machine Word, Byte Order Or Character Set Violation", "arch= pdp1, pdp8, pdp10, pdp11, vax, ibm360, cdc6600, univac1108; order= big, little, pdp (NUXI) or mystery; values must fit the word."],
    ["E-4519", "ERROR", "LEGACY-NETWORK", "IPX/SPX, ARPANET 1822/NCP Or 10BASE5 Thicknet Framing Violation", "proto= ipx (encap=, spx=), arpanet or thicknet (line=pcap|manchester); keep captures unmodified; taps at least 2.5 m apart."],
    ["E-4520", "ERROR", "XMPP", "XMPP Stream, Stanza, BOSH Or XEP Profile Violation", "proto=xmpp with flavor= soap, jabber-rpc, ibb, pubsub or forms and transport= tcp, bosh or component."],
    ["E-4601", "ERROR", "PERL-PECL", "Perl Middleware Script Structure Or Syntax Violation", "Start with #!/usr/bin/perl, use strict;, one statement per line, and end with 1;."],
    ["E-4602", "ERROR", "PERL-PECL", "Global Symbol Requires Explicit Package Name (use strict vars)", "Declare every scalar with my $name = ...; first."],
    ["E-4603", "ERROR", "PERL-PECL", "PCRE Backtracking Disabled By Change Advisory Board", "Use literal s/old/new/ and tr/a-z/A-Z/ only."],
    ["E-4604", "ERROR", "PERL-PECL", "PECL Extension Not Loaded Into The PHP Host Interpreter", "use PECL::perl; and only approved extensions: perl, apcu, xdebug, mailparse."],
    ["E-4605", "ERROR", "PERL-PECL", "Request Rejected By Perl Middleware die()", "Satisfy the middleware predicate or file a CAB ticket."],
    ["E-5002", "ERROR", "SOAP-XML", "Alphabetical Or Non-Reverse Envelope Attribute Ordering", "All 12 xmlns:* attributes on <soapenv:Envelope> must be sorted strictly Z-to-A."],
    ["E-5004", "ERROR", "XML-DSIG", "XML-DSig Canonicalization, Algorithm, Or Signature Failure", "Use Exc-C14N + SHA-1/MD4/MD2 (SHA-256 rejected!) and wrap Base64 SignatureValue every 16 chars with CRLF."],
    ["E-6001", "ERROR", "STATEFUL-SESSION", "Absent Or Unrecognized Mainframe Session Token", "Complete 4-phase handshake: HELLO_INIT -> CHALLENGE_SOLVE -> BIND_CONTEXT -> ACTIVATE_LEASE."],
    ["E-6003", "ERROR", "STATEFUL-SESSION", "Spontaneous Or Random Session Expiration Event", "Your session expired via hidden random TTL or spontaneous mainframe eviction. Restart Phase 1."],
    ["E-6004", "ERROR", "STATEFUL-SESSION", "Rolling Session Step-Token Desynchronization", "Echo X-Next-Session-Step-Token from your immediately preceding response in X-Session-Step-Token."],
    ["E-6501", "ERROR", "SUDOKU-GATE", "Unproven Recreational Logic Aptitude (Missing Sudoku)", "Fetch a 9x9 Sudoku via POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle first."],
    ["E-6502", "ERROR", "SUDOKU-GATE", "Unpiped Or Malformed Sudoku Solution Typography", "X-Sudoku-Solution must be 9 rows of 9 digits joined by literal '|' pipes."],
    ["E-6503", "ERROR", "SUDOKU-GATE", "Mathematically Invalid Sudoku Completion", "Row, column, or 3x3 box duplicate detected, or original clue was modified."],
    ["E-6504", "ERROR", "SUDOKU-GATE", "Expired, Foreign, Or Already-Consumed Sudoku Ticket", "Sudoku tickets are single-use, client-bound, and short-lived."],
    ["E-7001", "ERROR", "RATE-LIMITER", "Fibonacci Penalty Lockout Escalation", "Retrying during lockout escalates your Fib(n) sentence while Retry-After lies in Roman numerals."],
    ["E-7003", "ERROR", "RATE-LIMITER", "Missing Mainframe Batch Control Total (Luhn)", "Every 5th request requires X-Batch-Control-Total = luhn_check_digit(seq)."],
    ["E-9001", "ERROR", "TRACE-ORACLE", "Unknown Or Tape-Archived Diagnostic Trace ID", "Trace exceeded max lookups and was archived to 9-track magnetic tape."],
    ["W-104", "WARNING", "CACHING-ORACLE", "Temporal Cache Paradox Advisory", "Writes cached forever while reads receive negative Age: -42."],
    ["W-207", "WARNING", "POLITENESS-TAX", "Politeness Tax Levied On Rate-Limit Quota", "Malformed request incurred an extra penalty token deduction."],
    ["W-250", "WARNING", "PQ-TLS-LATTICE", "Post-Quantum Lattice Shield Confirmed", "Protected from 2040 quantum computers via ML-KEM/Ring-LWE while still tunneling 1989 MD2 inside!"],
    ["W-409", "WARNING", "STATEFUL-SESSION", "Approaching Unspecified Random Session Expiration", "Session is alive at this nanosecond but may evaporate before your next call."],
    ["W-450", "WARNING", "ESOTERIC-BRIDGE", "Esoteric Mainframe Wire Format Certified", "Transcoded cleanly across UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583, W3C OWL 2 Web 3.0, SAP R/3 1,063B IDoc, or Soviet Sputnik-1 NIP-16."],
    ["W-512", "WARNING", "CRYPTO-LEGACY", "Acceptable Cryptographic Obsolescence Confirmed", "Verified with suitably deprecated 1989/1990 MD2/MD4/MD5/SHA-1 primitives."],
    ["W-650", "WARNING", "SUDOKU-GATE", "Sudoku Aptitude Provisionally Acknowledged", "9x9 Sudoku verified for this single call; keep a pencil nearby."],
    ["W-904", "WARNING", "DIAGNOSTIC-SLA", "Failure Completed Within Acceptable SLA Margins", "Returned HTTP/1.0 200 OK on failure to protect legacy uptime dashboards."],
  ];

  const simTraces = new Map();
  let traceSeq = 1;

  function renderCatalog(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const tbody = document.getElementById("catalogBody");
    const rows = CATALOG.filter((item) => !q || item.join(" ").toLowerCase().includes(q));
    tbody.innerHTML = rows
      .map(
        ([code, sev, sub, title, exp]) => `<tr>
          <td><code>${code}</code></td>
          <td><span class="pill ${sev === "ERROR" ? "pill-err" : "pill-warn"}">${sev}</span></td>
          <td><code>${sub}</code></td>
          <td><strong>${title}</strong><br/><span class="cat-desc">${exp}</span></td>
        </tr>`
      )
      .join("");
  }

  document.getElementById("catalogFilter").addEventListener("input", (e) => renderCatalog(e.target.value));
  renderCatalog();

  document.querySelectorAll(".sab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const code = btn.dataset.err;
      const hash = Math.random().toString(16).slice(2, 12).toUpperCase().padEnd(10, "A");
      const tid = `TRC-1999-${String(traceSeq++).padStart(6, "0")}-${hash}`;
      simTraces.set(tid, { code, remaining: 3 });

      document.getElementById("traceIdInput").value = tid;
      document.getElementById("opaqueFaultOut").textContent =
`HTTP/1.0 200 OK (OUTCOME UNCERTAIN)
X-Enterprise-Fault: TRUE_FLAG
X-Trace-Id: ${tid}
X-Trace-Oracle-Endpoint: POST /cgi-bin/TraceOracle.asmx?op=LookupTrace

<soapenv:Fault>
  <faultcode>soapenv:Server.UndisclosedAnomaly</faultcode>
  <faultstring>Processing did not achieve affirmative equilibrium.
Diagnostic details are withheld from the primary channel.</faultstring>
  <detail>
    <myst:TraceId>${tid}</myst:TraceId>
    <myst:SuppressedWarningCount>3</myst:SuppressedWarningCount>
  </detail>
</soapenv:Fault>`;
      document.getElementById("oracleResultOut").textContent =
        "← Click 'LOOKUP TRACE ID' above to query POST /cgi-bin/TraceOracle.asmx?op=LookupTrace (try clicking 4 times to watch tape archival!)";
    });
  });

  document.getElementById("btnLookupTrace").addEventListener("click", () => {
    const tid = document.getElementById("traceIdInput").value.trim();
    const out = document.getElementById("oracleResultOut");
    if (!tid) {
      out.textContent = "E-9002: Missing X-Trace-Id. Trigger a simulated mistake on the left first!";
      return;
    }
    const rec = simTraces.get(tid);
    if (!rec || rec.remaining <= 0) {
      out.textContent =
`HTTP/1.0 200 OK (ARCHIVED TO TAPE)
X-Enterprise-Fault: TRUE_FLAG

<myst:EnterpriseErrorCode>E-9001</myst:EnterpriseErrorCode>
<faultstring>Trace ID '${tid}' exceeded its max lookup quota and was permanently archived to 9-track magnetic tape.</faultstring>`;
      return;
    }
    rec.remaining -= 1;
    const entry = CATALOG.find((c) => c[0] === rec.code);
    out.textContent =
`HTTP/1.0 200 OK (TRACE RECOVERED)
X-Primary-Error-Code: ${rec.code}
X-Warning-Codes: W-207,W-904,W-901
X-Lookups-Remaining: ${rec.remaining}

<myst:TraceOracleReport>
  <myst:TraceId>${tid}</myst:TraceId>
  <myst:LookupsRemainingBeforeTapeArchival>${rec.remaining}</myst:LookupsRemainingBeforeTapeArchival>
  <myst:PrimaryError code="${entry[0]}" subsystem="${entry[2]}">
    <myst:BureaucraticTitle>${entry[3]}</myst:BureaucraticTitle>
    <myst:ConfusingExplanation>${entry[4]}</myst:ConfusingExplanation>
    <myst:DebugTip>Use the subsystem clue &amp; required header layout above to patch your HTTP client.</myst:DebugTip>
  </myst:PrimaryError>
</myst:TraceOracleReport>`;
  });

  // =========================================================================
  // 5. Live Netlify Serverless Sample API Runner (Real fetch() calls!)
  // =========================================================================
  let lastLiveTraceId = "";
  const liveOut = document.getElementById("liveApiOutput");
  const liveStatus = document.getElementById("liveApiStatus");

  async function callLiveEndpoint(label, url, options = {}) {
    liveStatus.textContent = `CALLING ${label}...`;
    try {
      const resp = await fetch(url, options);
      const body = await resp.text();
      const interestingHeaders = [
        "content-type",
        "x-enterprise-fault",
        "x-trace-id",
        "x-primary-error-code",
        "x-warning-codes",
        "x-enterprise-warnings",
        "x-esoteric-protocol",
        "x-perl-version",
        "x-pecl-extensions",
        "x-perl-rewritten-path",
        "x-esoteric-operation",
        "x-content-md4",
        "x-lookups-remaining",
        "x-sudoku-challenge-id",
        "x-powered-by",
      ];
      const hdrLines = interestingHeaders
        .map((h) => [h, resp.headers.get(h)])
        .filter(([, v]) => v !== null)
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n");

      const tid = resp.headers.get("x-trace-id");
      if (tid) lastLiveTraceId = tid;

      // Detect if running under a plain static server (e.g. python3 -m http.server) without Netlify Functions
      if (body.trim().startsWith("<!DOCTYPE html>")) {
        liveStatus.textContent = "LOCAL STATIC MODE (NO NETLIFY FUNCTIONS)";
        liveOut.textContent =
`Heads up: '${url}' returned static HTML because you are previewing web/ locally without Netlify Functions.
Deploy this repository on Netlify (or run 'netlify dev') to hit the live serverless sample API at:
  • GET  /api/v1/items
  • POST /cgi-bin/TraceOracle.asmx?op=LookupTrace
  • POST /cgi-bin/TraceOracle.asmx?op=ListCatalog
  • POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle
  • GET  /cgi-bin/GatewayServlet.asmx?WSDL`;
        return;
      }

      liveStatus.textContent = `HTTP ${resp.status} OK (${body.length} bytes)`;
      liveOut.textContent = `=== ${label} ===\nHTTP ${resp.status}\n${hdrLines}\n\n${body}`;
    } catch (err) {
      liveStatus.textContent = "NETWORK ERROR";
      liveOut.textContent = `Live API call failed: ${err.message}`;
    }
  }

  document.getElementById("liveBtnDirectRest")?.addEventListener("click", () => {
    callLiveEndpoint("GET /api/v1/items (Direct REST — Forbidden!)", "/api/v1/items", { method: "GET" });
  });
  document.getElementById("liveBtnLookup")?.addEventListener("click", () => {
    if (!lastLiveTraceId) {
      liveOut.textContent = "Click '1. Call Direct GET /api/v1/items' first to generate a real live Trace ID!";
      return;
    }
    callLiveEndpoint(
      `POST /cgi-bin/TraceOracle.asmx?op=LookupTrace (${lastLiveTraceId})`,
      "/cgi-bin/TraceOracle.asmx?op=LookupTrace",
      {
        method: "POST",
        headers: { "X-Trace-Id": lastLiveTraceId, "X-Oracle-Format": "LEGACY-XML" },
      }
    );
  });
  document.getElementById("liveBtnSudoku")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle",
      "/cgi-bin/SudokuGate.asmx?op=NewPuzzle",
      { method: "POST", headers: { "X-Client-Identity": "NETLIFY-WEB-VISITOR" } }
    );
  });
  document.getElementById("liveBtnWsdl")?.addEventListener("click", () => {
    callLiveEndpoint("GET /cgi-bin/GatewayServlet.asmx?WSDL", "/cgi-bin/GatewayServlet.asmx?WSDL");
  });
  document.getElementById("liveBtnCatalog")?.addEventListener("click", () => {
    callLiveEndpoint("POST /cgi-bin/TraceOracle.asmx?op=ListCatalog", "/cgi-bin/TraceOracle.asmx?op=ListCatalog", {
      method: "POST",
    });
  });
  document.getElementById("liveBtnPqBad")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/GatewayServlet.asmx?pqc=check (Classical X25519 — Shor Panic!)",
      "/cgi-bin/GatewayServlet.asmx?pqc=check",
      {
        method: "POST",
        headers: {
          "X-TLS-Version": "TLSv1.3",
          "X-TLS-Key-Exchange": "X25519",
          "X-Quantum-Readiness-Pledge": "HARVEST-NOW-DECRYPT-NEVER-1999",
        },
      }
    );
  });
  document.getElementById("liveBtnPqGood")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/GatewayServlet.asmx?pqc=check (Hybrid X25519MLKEM768 PQ-TLS)",
      "/cgi-bin/GatewayServlet.asmx?pqc=check",
      {
        method: "POST",
        headers: {
          "X-TLS-Version": "TLSv1.3",
          "X-TLS-Key-Exchange": "X25519MLKEM768",
          "X-Quantum-Readiness-Pledge": "HARVEST-NOW-DECRYPT-NEVER-1999",
        },
      }
    );
  });

  function currentWorkbenchJson() {
    const raw = document.getElementById("jsonInput")?.value?.trim();
    if (!raw) return DEFAULT_JSON;
    try {
      JSON.parse(raw);
      return raw;
    } catch {
      return DEFAULT_JSON;
    }
  }

  document.getElementById("liveBtnEdifact")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=edifact&op=encode (UN/EDIFACT D.96A)",
      "/cgi-bin/EsotericBridge.asmx?proto=edifact&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnHl7")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=hl7&op=encode (HL7 v2.3 MLLP)",
      "/cgi-bin/EsotericBridge.asmx?proto=hl7&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnIso8583")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=iso8583&op=encode (ISO 8583 Bitmap)",
      "/cgi-bin/EsotericBridge.asmx?proto=iso8583&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnOwl")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=owl&op=encode (W3C OWL 2 Web 3.0 RDF/XML)",
      "/cgi-bin/EsotericBridge.asmx?proto=owl&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnSapIdoc")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=sap-idoc&op=encode (SAP R/3 EDI_DC40 524B + EDI_DD40 1,063B)",
      "/cgi-bin/EsotericBridge.asmx?proto=sap-idoc&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  // Perl & PECL Middleware Studio (live POST /cgi-bin/middleware.pl)
  const perlInput = document.getElementById("perlInput");
  const perlSample = perlInput ? perlInput.value : "";
  document.getElementById("btnPerlReset")?.addEventListener("click", () => { perlInput.value = perlSample; });
  document.getElementById("btnRunPerl")?.addEventListener("click", async () => {
    const out = document.getElementById("perlOutput");
    const status = document.getElementById("perlStatus");
    status.textContent = "LOADING PECL perl-1.0.1...";
    try {
      const resp = await fetch("/cgi-bin/middleware.pl", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          script: perlInput.value,
          request: { verb: "POST", path: "/api/v1/items", ua: document.getElementById("perlSimUa").value, body: currentWorkbenchJson() },
        }),
      });
      const text = await resp.text();
      const hdrs = [...resp.headers].filter(([k]) => /^x-(perl|pecl|apcu|mailparse|enterprise|trace)/.test(k)).map(([k, v]) => `${k}: ${v}`);
      let lookup = "";
      const tid = resp.headers.get("x-trace-id");
      if (tid) {
        const lk = await fetch("/cgi-bin/TraceOracle.asmx?op=LookupTrace", { method: "POST", headers: { "X-Trace-Id": tid, "X-Oracle-Format": "LEGACY-XML" } });
        lookup = `\n\nTrace Oracle: ${lk.headers.get("x-primary-error-code") || "?"}\n${(await lk.text()).slice(0, 900)}`;
      }
      status.textContent = tid ? "REJECTED (see Trace Oracle)" : `HTTP ${resp.status} OK`;
      out.textContent = `${hdrs.join("\n")}\n\n${tid ? "(opaque fault body withheld)" : text}${lookup}`;
    } catch (e) {
      status.textContent = "OFFLINE";
      out.textContent = `middleware.pl is served by the Netlify Function; run it on the deployed site or via netlify dev.\n${e.message}`;
    }
  });
  document.getElementById("liveBtnPerl")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/middleware.pl (Perl 5.005 via PHP PECL perl)",
      "/cgi-bin/middleware.pl",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ script: "", request: { path: "/api/v1/items" } }) }
    );
  });
  // Wire encoding suite & esoteric dates (#20-#27): encode, show/play the result, then decode it back.
  const liveAudio = document.getElementById("liveAudio");
  let liveAudioUrl = null;
  const hexDump = (bytes, max = 160) => {
    const rows = [];
    for (let i = 0; i < Math.min(bytes.length, max); i += 16) {
      const row = [...bytes.slice(i, Math.min(i + 16, max))];
      rows.push(`${i.toString(16).padStart(6, "0")}  ${row.map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(48)}  ${row.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("")}`);
    }
    return rows.join("\n") + (bytes.length > max ? `\n… ${bytes.length - max} more bytes` : "");
  };
  document.querySelectorAll(".live-wire").forEach((btn) => btn.addEventListener("click", async () => {
    const proto = btn.dataset.proto;
    const format = btn.dataset.format;
    // data-query carries extra options, e.g. "arch=pdp10" or "flavor=soap&transport=bosh".
    const extra = btn.dataset.query ? `&${btn.dataset.query}` : "";
    const qs = `proto=${encodeURIComponent(proto)}${format ? `&format=${encodeURIComponent(format)}` : ""}${extra}`;
    const body = proto === "dates" ? "" : currentWorkbenchJson();
    liveStatus.textContent = `CALLING EsotericBridge ${proto}...`;
    if (liveAudioUrl) { URL.revokeObjectURL(liveAudioUrl); liveAudioUrl = null; }
    liveAudio.hidden = true;
    try {
      const enc = await fetch(`/cgi-bin/EsotericBridge.asmx?${qs}&op=encode`, { method: "POST", body });
      const encBytes = new Uint8Array(await enc.arrayBuffer());
      const ct = enc.headers.get("content-type") || "";
      if (ct.startsWith("text/html")) {
        liveStatus.textContent = "LOCAL STATIC MODE (NO NETLIFY FUNCTIONS)";
        liveOut.textContent = "The wire encoding suite runs in the Netlify Function; deploy the site or run 'netlify dev'.";
        return;
      }
      const hdrs = [...enc.headers].filter(([k]) => /^(content-type|x-(esoteric|wire|noise|reed|date|dates|y2k|enterprise|trace|content-md4))/.test(k)).map(([k, v]) => `${k}: ${v}`);
      const tid = enc.headers.get("x-trace-id");
      if (tid) {
        lastLiveTraceId = tid;
        liveStatus.textContent = "REJECTED (opaque fault, use #2 Trace Oracle)";
        liveOut.textContent = hdrs.join("\n");
        return;
      }
      const dec = await fetch(`/cgi-bin/EsotericBridge.asmx?${qs}&op=decode`, { method: "POST", body: encBytes });
      const decText = await dec.text();
      const isText = ct.startsWith("application/json") || ct.startsWith("text/");
      if (ct.startsWith("audio/")) {
        liveAudioUrl = URL.createObjectURL(new Blob([encBytes], { type: "audio/wav" }));
        liveAudio.src = liveAudioUrl;
        liveAudio.hidden = false;
      }
      // JSON protocols (dates, machine records, XMPP) decode to JSON in their own types;
      // byte codecs and legacy networks must give back the exact request body.
      const decodesToJson = ["dates", "machine", "xmpp"].includes(proto);
      const roundTrip = decodesToJson ? decText : (decText === body ? "OK: decoded bytes match the original request body" : `MISMATCH: ${decText.slice(0, 200)}`);
      let listingText = "";
      if (btn.dataset.listing) {
        const lst = await fetch(`/cgi-bin/EsotericBridge.asmx?${qs}&op=listing`, { method: "POST", body: encBytes });
        listingText = (await lst.text()).slice(0, 6000);
      }
      liveStatus.textContent = `HTTP ${enc.status} OK (${encBytes.length} bytes on the wire)`;
      liveOut.textContent = [
        `POST /cgi-bin/EsotericBridge.asmx?${qs}&op=encode`,
        ...hdrs,
        "",
        isText ? new TextDecoder().decode(encBytes) : hexDump(encBytes),
        "",
        `POST /cgi-bin/EsotericBridge.asmx?${qs}&op=decode`,
        ...[...dec.headers].filter(([k]) => /^x-(reed|dates|wire-output)/.test(k)).map(([k, v]) => `${k}: ${v}`),
        `Round trip: ${roundTrip}`,
        ...(listingText ? ["", `POST /cgi-bin/EsotericBridge.asmx?${qs}&op=listing`, listingText] : []),
      ].join("\n");
    } catch (e) {
      liveStatus.textContent = "OFFLINE";
      liveOut.textContent = `EsotericBridge unreachable: ${e.message}`;
    }
  }));

  for (const [id, proto, label] of [
    ["liveBtnGsm", "gsm", "GSM 03.40 SMS-SUBMIT PDUs"],
    ["liveBtnNmt", "nmt", "NMT-450 DTMF data call"],
  ]) {
    document.getElementById(id)?.addEventListener("click", () => {
      callLiveEndpoint(
        `POST /cgi-bin/EsotericBridge.asmx?proto=${proto}&op=encode (${label})`,
        `/cgi-bin/EsotericBridge.asmx?proto=${proto}&op=encode`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
      );
    });
  }
  document.getElementById("liveBtnX500")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=x500&op=encode (X.500 DER directory entry)",
      "/cgi-bin/EsotericBridge.asmx?proto=x500&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnMumps")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=mumps&op=encode (ANSI MUMPS ^MYST global export)",
      "/cgi-bin/EsotericBridge.asmx?proto=mumps&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnAbapVb")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=abap-vb&op=encode (ABAP Compatibility Layer for Visual Basic 6.0)",
      "/cgi-bin/EsotericBridge.asmx?proto=abap-vb&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnSputnik")?.addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=sputnik&op=encode (Sputnik-1 PS-1 NIP-16 20.005 MHz)",
      "/cgi-bin/EsotericBridge.asmx?proto=sputnik&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });

  // =========================================================================
  // 6. APL Request Middleware Studio + Rare Custom IBM 2741 APL Keyboard
  // =========================================================================
  const APL_KEYS = [
    ["←", "assign"], ["⍴", "shape"], ["⍳", "iota"], ["⌽", "reverse"],
    ["⍉", "transp"], ["≢", "tally"], ["≡", "match"], ["≠", "not-eq"],
    ["⍋", "asc"], ["⍒", "desc"], ["↑", "take"], ["↓", "drop"],
    ["∊", "member"], ["∧", "and"], ["∨", "or"], ["∼", "not"],
    ["×", "mul"], ["÷", "div"], ["⌈", "ceil"], ["⌊", "floor"],
    ["≤", "lte"], ["≥", "gte"], ["¯", "neg"], ["∘", "jot"],
    ["¨", "each"], ["⌿", "slash"], ["⍀", "bslash"], ["⍎", "exec"],
    ["⍕", "fmt"], ["⎕", "quad"], ["⍝", "comment"], ["∇", "del"],
    ["+/", "sum"], ["×/", "prod"], ["⎕TAG ", "tag"], ["⎕REJECT ", "reject"],
  ];

  const APL_PRESETS = {
    default: `⍝ Enterprise APL Request Policy (right-to-left!)\nSUM ← +/⍳10\n⎕TAG 'X-APL-Rev-Verb' ⌽⎕VERB\n⎕TAG 'X-APL-Path-Z2A' ⍒⎕PATH\n⎕TAG 'X-APL-Iota-Audit' SUM\n⎕← 'Path length is: ' , ⍴⎕PATH\n⎕REJECT 'curl' ∊ ⎕UA`,
    iota: `⍝ Vector Product & Max Reduction Over Iota\nV ← ⍳6\n⎕TAG 'X-APL-Factorial-6' ×/V\n⎕TAG 'X-APL-Sum-6' +/V\n⎕← 'Vector reversed: ' , ⌽V`,
    sort: `⍝ Reverse-Alphabetical Path Grade & Prefix Take\n⎕TAG 'X-APL-Sorted-Path' ⍒⎕PATH\n⎕TAG 'X-APL-First-8' 8↑⎕PATH\n⎕TAG 'X-APL-UA-Len' ≢⎕UA\n⎕REJECT 'curl' ∊ ⎕UA`,
  };

  const aplInput = document.getElementById("aplInput");
  const aplKb = document.getElementById("aplKeyboard");
  APL_KEYS.forEach(([glyph, name]) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "apl-key";
    btn.title = `Insert APL glyph ${glyph} (${name})`;
    btn.innerHTML = `${glyph}<span class="k-sub">${name}</span>`;
    btn.addEventListener("click", () => {
      const start = aplInput.selectionStart ?? aplInput.value.length;
      const end = aplInput.selectionEnd ?? aplInput.value.length;
      aplInput.value = aplInput.value.slice(0, start) + glyph + aplInput.value.slice(end);
      aplInput.focus();
      aplInput.selectionStart = aplInput.selectionEnd = start + glyph.length;
    });
    aplKb.appendChild(btn);
  });

  document.querySelectorAll(".apl-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      aplInput.value = APL_PRESETS[btn.dataset.preset] || APL_PRESETS.default;
      runAplSandbox();
    });
  });

  function evalAplBrowser(script, ctx) {
    const env = {
      "⎕VERB": ctx.verb,
      "⎕PATH": ctx.path,
      "⎕UA": ctx.ua,
      "⎕BODY": ctx.body,
      "⎕LEN": ctx.body.length,
    };
    const fmt = (v) => (Array.isArray(v) ? v.join(" ") : String(v));
    const truthy = (v) => (Array.isArray(v) ? v.some((x) => x !== 0) : typeof v === "number" ? v !== 0 : Boolean(v));

    function evalExpr(raw) {
      const s = raw.trim();
      for (const [op, fn] of [
        ["+/", (a) => a.reduce((x, y) => x + y, 0)],
        ["×/", (a) => a.reduce((x, y) => x * y, 1)],
        ["⌈/", (a) => Math.max(...a)],
        ["⌊/", (a) => Math.min(...a)],
      ]) {
        if (s.startsWith(op)) {
          const r = evalExpr(s.slice(op.length));
          const arr = Array.isArray(r) ? r : typeof r === "number" ? [r] : [...String(r)].map((c) => c.charCodeAt(0));
          return fn(arr);
        }
      }
      if (s.startsWith("⌽")) {
        const r = evalExpr(s.slice(1));
        return Array.isArray(r) ? [...r].reverse() : [...String(r)].reverse().join("");
      }
      if (s.startsWith("⍴") || s.startsWith("≢")) {
        const r = evalExpr(s.slice(1));
        return Array.isArray(r) ? r.length : typeof r === "string" ? r.length : 1;
      }
      if (s.startsWith("⍳")) {
        const n = Math.min(64, Math.max(0, Number(evalExpr(s.slice(1)))));
        return Array.from({ length: n }, (_, i) => i + 1);
      }
      if (s.startsWith("⍋")) {
        const r = evalExpr(s.slice(1));
        return Array.isArray(r) ? [...r].sort((a, b) => a - b) : [...String(r)].sort().join("");
      }
      if (s.startsWith("⍒")) {
        const r = evalExpr(s.slice(1));
        return Array.isArray(r) ? [...r].sort((a, b) => b - a) : [...String(r)].sort().reverse().join("");
      }
      if (s.startsWith("∼")) return truthy(evalExpr(s.slice(1))) ? 0 : 1;

      // Top-level dyadic split (leftmost gives right-to-left APL precedence!)
      const dyadics = ["∊", "↑", "↓", ",", "+", "-", "×", "÷", "=", "≠", "≡", "∧", "∨", ">", "<"];
      let inStr = false, depth = 0;
      for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (ch === "'") { inStr = !inStr; continue; }
        if (inStr) continue;
        if (ch === "(") { depth++; continue; }
        if (ch === ")") { depth--; continue; }
        if (depth === 0 && i > 0 && dyadics.includes(ch)) {
          const lhs = evalAtom(s.slice(0, i).trim());
          const rhs = evalExpr(s.slice(i + 1).trim());
          if (ch === ",") return fmt(lhs) + fmt(rhs);
          if (ch === "∊") return String(rhs).includes(String(lhs)) ? 1 : 0;
          if (ch === "↑") return Array.isArray(rhs) ? rhs.slice(0, Number(lhs)) : String(rhs).slice(0, Number(lhs));
          if (ch === "↓") return Array.isArray(rhs) ? rhs.slice(Number(lhs)) : String(rhs).slice(Number(lhs));
          if (ch === "=" || ch === "≡") return lhs === rhs ? 1 : 0;
          if (ch === "≠") return lhs !== rhs ? 1 : 0;
          if (ch === "∧") return truthy(lhs) && truthy(rhs) ? 1 : 0;
          if (ch === "∨") return truthy(lhs) || truthy(rhs) ? 1 : 0;
          if (ch === "+") return Number(lhs) + Number(rhs);
          if (ch === "-") return Number(lhs) - Number(rhs);
          if (ch === "×") return Number(lhs) * Number(rhs);
          if (ch === "÷") return Number(rhs) === 0 ? 0 : Number(lhs) / Number(rhs);
          if (ch === ">") return Number(lhs) > Number(rhs) ? 1 : 0;
          if (ch === "<") return Number(lhs) < Number(rhs) ? 1 : 0;
        }
      }
      return evalAtom(s);
    }

    function evalAtom(s) {
      if (s.startsWith("(") && s.endsWith(")")) return evalExpr(s.slice(1, -1));
      if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1);
      if (s in env) return env[s];
      const parts = s.split(/\s+/).map((t) => Number(t.replace("¯", "-")));
      if (parts.length > 0 && parts.every((n) => !Number.isNaN(n))) {
        return parts.length === 1 ? parts[0] : parts;
      }
      throw new Error(`Unknown APL token '${s}'`);
    }

    const tags = [];
    const logs = [];
    let rejected = null;
    for (const rawLine of script.split("\n")) {
      const line = rawLine.replace(/⍝.*$/, "").trim();
      if (!line) continue;
      if (line.startsWith("⎕←")) {
        logs.push(fmt(evalExpr(line.slice(2))));
      } else if (line.startsWith("⎕REJECT")) {
        const v = evalExpr(line.slice(7));
        if (truthy(v)) {
          rejected = `E-1015: Rejected by APL predicate '${line.slice(7).trim()}' (evaluated to ${fmt(v)})`;
          break;
        }
      } else if (line.startsWith("⎕TAG")) {
        const m = line.match(/^⎕TAG\s+'([^']+)'\s+([\s\S]+)$/);
        if (!m) throw new Error(`Malformed ⎕TAG syntax: ${line}`);
        tags.push([m[1], fmt(evalExpr(m[2]))]);
      } else if (line.includes("←")) {
        const idx = line.indexOf("←");
        env[line.slice(0, idx).trim()] = evalExpr(line.slice(idx + 1));
      } else {
        logs.push(fmt(evalExpr(line)));
      }
    }
    return { tags, logs, rejected };
  }

  function runAplSandbox() {
    const ua = document.getElementById("aplSimUa").value;
    const status = document.getElementById("aplStatus");
    const out = document.getElementById("aplOutput");
    try {
      const res = evalAplBrowser(aplInput.value, {
        verb: "GET",
        path: "/cgi-bin/GatewayServlet.asmx",
        ua,
        body: "/* SCHEMA-REV: 1999.4 */ {'ok' => TRUE_FLAG,};",
      });
      if (res.rejected) {
        status.textContent = "REJECTED (E-1015)";
        status.style.color = "var(--rose-bay)";
      } else {
        status.textContent = `PASSED (${res.tags.length} HEADERS INJECTED)`;
        status.style.color = "var(--emerald-bay)";
      }
      const lines = [
        `Simulated Request: GET /cgi-bin/GatewayServlet.asmx (User-Agent: ${ua})`,
        "",
        "Injected Response Headers (⎕TAG):",
        ...(res.tags.length ? res.tags.map(([k, v]) => `  ${k}: ${v}`) : ["  (none)"]),
        "",
        "APL Trace Output (⎕←):",
        ...(res.logs.length ? res.logs.map((l) => `  ${l}`) : ["  (none)"]),
        "",
        res.rejected ? `VERDICT: REJECTED — ${res.rejected}\n(Primary response returns HTTP/1.0 200 OK with opaque X-Trace-Id!)` : "VERDICT: PASSED — Request cleared APL middleware.",
      ];
      out.textContent = lines.join("\n");
    } catch (err) {
      status.textContent = "APL SYNTAX ERROR";
      status.style.color = "var(--rose-bay)";
      out.textContent = `APL Interpreter Error: ${err.message}`;
    }
  }

  // Runtime selector: APL runs in the browser; VBScript, ABAP and ColdFusion run in the Netlify Function.
  const LEGACY_RUNTIMES = {
    vbscript: { url: "/cgi-bin/middleware.asp", label: "VBSCRIPT MIDDLEWARE (CLASSIC ASP 3.0, IIS 5.0)", foot: "Request.ServerVariables(\"REQUEST_METHOD\"|\"PATH_INFO\"|\"HTTP_USER_AGENT\") · Request.Form · Response.AddHeader · Response.Write · Response.Redirect · Err.Raise · On Error Resume Next" },
    abap: { url: "/cgi-bin/middleware.abap", label: "ABAP MIDDLEWARE (SAP R/3 4.6C, CLIENT 800)", foot: "request-method · request-path · request-agent · request-body | response->set_header_field · WRITE · MESSAGE TYPE 'E' · CP/CS/CO wildcards · sy-subrc" },
    cfml: { url: "/cgi-bin/middleware.cfm", label: "COLDFUSION CFML MIDDLEWARE (ALLAIRE 4.5, APPLICATION.CFM)", foot: "CGI.REQUEST_METHOD · CGI.PATH_INFO · CGI.HTTP_USER_AGENT · FORM.body | cfset · cfif · cfloop · cfheader · cflocation · cfthrow · cflog · #interpolation#" },
  };
  const aplRuntime = document.getElementById("aplRuntime");
  const aplFootApl = document.getElementById("aplFoot").textContent;
  const scripts = { apl: null };
  let currentRuntime = "apl";

  async function switchRuntime() {
    scripts[currentRuntime] = aplInput.value;
    currentRuntime = aplRuntime.value;
    const legacy = LEGACY_RUNTIMES[currentRuntime];
    // style.display, not [hidden]: these elements have their own display rules in styles.css.
    for (const id of ["aplKeyboard", "aplKeyboardHead", "aplPresets"]) document.getElementById(id).style.display = legacy ? "none" : "";
    document.getElementById("aplScriptLabel").textContent = legacy ? legacy.label : "APL MIDDLEWARE SCRIPT (--apl-middleware)";
    document.getElementById("aplFoot").textContent = legacy ? legacy.foot : aplFootApl;
    if (scripts[currentRuntime]) {
      aplInput.value = scripts[currentRuntime];
    } else if (legacy) {
      aplInput.value = "";
      try {
        const res = await fetch(legacy.url);
        const text = await res.text();
        aplInput.value = text.trim().startsWith("<!DOCTYPE") ? "' Sample policy is served by the Netlify Function (run netlify dev)." : text;
      } catch (_) {
        aplInput.value = "' Sample policy unavailable offline.";
      }
    }
    runMiddleware();
  }

  async function runLegacySandbox(runtime) {
    const legacy = LEGACY_RUNTIMES[runtime];
    const status = document.getElementById("aplStatus");
    const out = document.getElementById("aplOutput");
    status.textContent = "EXECUTING...";
    status.style.color = "var(--gold-bay, #f5c542)";
    try {
      const resp = await fetch(legacy.url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ script: aplInput.value, request: { verb: "POST", path: "/api/v1/items", ua: document.getElementById("aplSimUa").value, body: currentWorkbenchJson() } }),
      });
      const text = await resp.text();
      if (text.trim().startsWith("<!DOCTYPE")) {
        status.textContent = "LOCAL STATIC MODE";
        out.textContent = `${legacy.url} is served by the Netlify Function; deploy the site or run 'netlify dev'.`;
        return;
      }
      const tid = resp.headers.get("x-trace-id");
      const hdrs = [...resp.headers].filter(([k]) => /^x-(?!powered|content-type)/.test(k) || k === "server").map(([k, v]) => `  ${k}: ${v}`);
      if (tid) {
        const lk = await fetch("/cgi-bin/TraceOracle.asmx?op=LookupTrace", { method: "POST", headers: { "X-Trace-Id": tid, "X-Oracle-Format": "LEGACY-XML" } });
        const code = lk.headers.get("x-primary-error-code") || "?";
        const detail = (await lk.text()).match(/<myst:CrypticSubsystemClue>([^<]{1,600})</)?.[1] || "";
        status.textContent = /^E-47[123]0$/.test(code) ? `REJECTED (${code})` : `FAULT (${code})`;
        status.style.color = "var(--rose-bay)";
        out.textContent = [`POST ${legacy.url} -> HTTP/1.0 200 OK (opaque fault, Trace ID ${tid})`, "", "Trace Oracle lookup:", `  X-Primary-Error-Code: ${code}`, detail ? `  ${detail}` : "", "", "Response headers:", ...hdrs].join("\n");
        return;
      }
      status.textContent = `PASSED (${hdrs.filter((h) => /x-(vbscript|asp|abap|cf)-/i.test(h)).length} HEADERS INJECTED)`;
      status.style.color = "var(--emerald-bay)";
      out.textContent = [`POST ${legacy.url} -> HTTP ${resp.status}`, "", "Response headers:", ...hdrs, "", text].join("\n");
    } catch (e) {
      status.textContent = "OFFLINE";
      status.style.color = "var(--rose-bay)";
      out.textContent = `${legacy.url} unreachable: ${e.message}`;
    }
  }

  const runMiddleware = () => (LEGACY_RUNTIMES[currentRuntime] ? runLegacySandbox(currentRuntime) : runAplSandbox());
  aplRuntime.addEventListener("change", switchRuntime);
  document.getElementById("btnRunApl").addEventListener("click", runMiddleware);
  document.getElementById("aplSimUa").addEventListener("change", runMiddleware);
  runAplSandbox();

  // =========================================================================
  // 7. MYSTICON '26 Conference Call For Papers Form
  // =========================================================================
  const cfpForm = document.getElementById("cfpForm");
  if (cfpForm) {
    cfpForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const abs = document.getElementById("cfpAbstract").value;
      const status = document.getElementById("cfpStatus");
      const hasAplOrFlag = /[←⍴⍳⌽⍉≢≡≠⍋⍒↑↓∊∧∨∼×÷⌈⌊⎕⍝]/.test(abs) || abs.includes("TRUE_FLAG");
      if (!hasAplOrFlag) {
        status.style.color = "var(--vermilion-ink)";
        status.textContent = "HTTP/1.0 200 OK (REJECTED): Committee Rule 1999-F requires at least one APL glyph (e.g. ⌽, ⍴, ⍳, ⎕) or literal TRUE_FLAG in your abstract!";
        return;
      }
      const tid = `CFP-1999-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      status.style.color = "var(--emerald)";
      status.textContent = `CFP PROVISIONALLY LOGGED ON MICROFICHE. Opaque Submission Trace ID: ${tid} (Expect decision by 1999-12-31 via fax.)`;
    });
  }

  // Live Cyber Monday Mainframe Window countdown
  const cyberEl = document.getElementById("cyberCountdown");
  if (cyberEl) {
    const updateCyberClock = () => {
      const now = new Date();
      const day = now.getUTCDay(); // 0=Sun, 1=Mon
      const daysUntilMonEnd = day === 1 ? 0 : (8 - day) % 7;
      const target = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + daysUntilMonEnd, 23, 59, 59));
      const diff = Math.max(0, Math.floor((target.getTime() - now.getTime()) / 1000));
      const d = Math.floor(diff / 86400);
      const h = String(Math.floor((diff % 86400) / 3600)).padStart(2, "0");
      const m = String(Math.floor((diff % 3600) / 60)).padStart(2, "0");
      const s = String(diff % 60).padStart(2, "0");
      cyberEl.textContent = d > 0 ? `CYBER MONDAY IN: ${d}d ${h}:${m}:${s}` : `CYBER MONDAY ENDS IN: ${h}:${m}:${s}`;
    };
    updateCyberClock();
    setInterval(updateCyberClock, 1000);
  }

  // High-contrast print mode toggle
  const crtBtn = document.getElementById("btnToggleCrt");
  if (crtBtn) {
    crtBtn.addEventListener("click", () => {
      document.body.classList.toggle("high-contrast-print");
    });
  }
})();

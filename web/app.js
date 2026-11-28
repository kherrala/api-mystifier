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
  let lastRendered = { jsn99: "", soap: "", hex: "", edifact: "", hl7: "", iso8583: "", owl: "", sapidoc: "", sputnik: "", meta: "" };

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

  document.getElementById("liveBtnDirectRest").addEventListener("click", () => {
    callLiveEndpoint("GET /api/v1/items (Direct REST — Forbidden!)", "/api/v1/items", { method: "GET" });
  });
  document.getElementById("liveBtnLookup").addEventListener("click", () => {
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
  document.getElementById("liveBtnSudoku").addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle",
      "/cgi-bin/SudokuGate.asmx?op=NewPuzzle",
      { method: "POST", headers: { "X-Client-Identity": "NETLIFY-WEB-VISITOR" } }
    );
  });
  document.getElementById("liveBtnWsdl").addEventListener("click", () => {
    callLiveEndpoint("GET /cgi-bin/GatewayServlet.asmx?WSDL", "/cgi-bin/GatewayServlet.asmx?WSDL");
  });
  document.getElementById("liveBtnCatalog").addEventListener("click", () => {
    callLiveEndpoint("POST /cgi-bin/TraceOracle.asmx?op=ListCatalog", "/cgi-bin/TraceOracle.asmx?op=ListCatalog", {
      method: "POST",
    });
  });
  document.getElementById("liveBtnPqBad").addEventListener("click", () => {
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
  document.getElementById("liveBtnPqGood").addEventListener("click", () => {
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

  document.getElementById("liveBtnEdifact").addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=edifact&op=encode (UN/EDIFACT D.96A)",
      "/cgi-bin/EsotericBridge.asmx?proto=edifact&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnHl7").addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=hl7&op=encode (HL7 v2.3 MLLP)",
      "/cgi-bin/EsotericBridge.asmx?proto=hl7&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnIso8583").addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=iso8583&op=encode (ISO 8583 Bitmap)",
      "/cgi-bin/EsotericBridge.asmx?proto=iso8583&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnOwl").addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=owl&op=encode (W3C OWL 2 Web 3.0 RDF/XML)",
      "/cgi-bin/EsotericBridge.asmx?proto=owl&op=encode",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: currentWorkbenchJson() }
    );
  });
  document.getElementById("liveBtnSapIdoc").addEventListener("click", () => {
    callLiveEndpoint(
      "POST /cgi-bin/EsotericBridge.asmx?proto=sap-idoc&op=encode (SAP R/3 EDI_DC40 524B + EDI_DD40 1,063B)",
      "/cgi-bin/EsotericBridge.asmx?proto=sap-idoc&op=encode",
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

  document.getElementById("btnRunApl").addEventListener("click", runAplSandbox);
  document.getElementById("aplSimUa").addEventListener("change", runAplSandbox);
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

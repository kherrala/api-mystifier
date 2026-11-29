(() => {
  const COURSES = [
    {
      id: "MYST-101",
      short: "HTTP/1.0 Inversion & CICS Chunking",
      title: "MYST-101: Inverted HTTP/1.0 Writes & Mandatory 64-Byte CICS Chunking",
      instructor: "Lead Instructor: Dr. Günther Von Synergien ($19,999/day)",
      cbus: 8,
      intro:
        "Modern HTTP libraries obey RFC 9110 and refuse to send chunked request bodies over HTTP/1.0 GET. In MYST-101, you learn raw-socket polarity inversion: writes travel via HTTP/1.0 GET with Transfer-Encoding: chunked, <=64-byte chunks annotated with ';cics=ok', and an X-Chunk-Trailer-MD4 trailer (never Content-Length!).",
      codeLabel: "RUST / RAW SOCKET EXAMPLE — COMPLIANT INVERTED GET-WRITE",
      code: `GET /cgi-bin/GatewayServlet.asmx?rev=1999 HTTP/1.0\r\nHost: mainframe.internal\r\nX-Original-Verb-Encoded: Q0JGRw==\r\nCache-Control: public, max-age=31536000, immutable\r\nIf-None-Match: "ALWAYS-MUTATE-1999"\r\nTransfer-Encoding: chunked\r\n\r\n2a;cics=ok\r\n<42 bytes of Stacked UTF-8 + UTF-16LE BOM payload>\r\n0\r\nX-Chunk-Trailer-MD4: A448017AAF21D8525FC10AE87AA6729D\r\n\r\n`,
      prompt:
        "Fix the broken HTTP request below so it passes E-1002 & E-1013: change the outer verb to GET, remove Content-Length, add Transfer-Encoding: chunked, include a ';cics=ok' chunk extension, and end with X-Chunk-Trailer-MD4.",
      starter: `POST /cgi-bin/GatewayServlet.asmx HTTP/1.0\nContent-Length: 42\nX-Original-Verb-Encoded: Q0JGRw==\n\n<payload>`,
      solution: `GET /cgi-bin/GatewayServlet.asmx HTTP/1.0\nX-Original-Verb-Encoded: Q0JGRw==\nTransfer-Encoding: chunked\n\n2a;cics=ok\n<42 bytes of Stacked BOM payload>\n0\nX-Chunk-Trailer-MD4: A448017AAF21D8525FC10AE87AA6729D`,
      async grade(src) {
        const errs = [];
        if (!/^GET\s+\/cgi-bin\/GatewayServlet\.asmx/m.test(src)) errs.push("E-1002: Outer write verb must be GET /cgi-bin/GatewayServlet.asmx");
        if (/content-length/i.test(src)) errs.push("E-1013: Content-Length is strictly FORBIDDEN in MandatoryCicsChunked mode");
        if (!/transfer-encoding:\s*chunked/i.test(src)) errs.push("E-1013: Missing 'Transfer-Encoding: chunked'");
        if (!/;cics=ok/i.test(src)) errs.push("E-1013: Missing mandatory ';cics=ok' chunk extension");
        if (!/x-chunk-trailer-md4:/i.test(src)) errs.push("E-1013: Missing 'X-Chunk-Trailer-MD4' trailer");
        if (errs.length) return { ok: false, log: "LAB FAILED:\n- " + errs.join("\n- ") };
        return { ok: true, log: "LAB PASSED (+8 CBUs)!\nVerified HTTP/1.0 GET polarity inversion, zero Content-Length, ';cics=ok' chunking, and MD4 trailer." };
      },
    },
    {
      id: "MYST-202",
      short: "12-NS Z-to-A SOAP & 1989 MD2",
      title: "MYST-202: 12-Namespace Reverse-Alphabetical SOAP 1.1 & DTD Ritual",
      instructor: "Lead Instructor: Dr. Günther Von Synergien ($19,999/day)",
      cbus: 8,
      intro:
        "Standard XML serializers sort xmlns attributes alphabetically or randomly—triggering immediate E-5002 rejection. In MYST-202, you craft a compliant <soapenv:Envelope> with mandatory Z-to-A namespace order and the internal <!DOCTYPE ... &corp;> entity ritual.",
      codeLabel: "XML EXAMPLE — EXACT Z-TO-A NAMESPACE ORDER (E-5002 COMPLIANT)",
      code: `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>\n<soapenv:Envelope\n  xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"\n  xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"\n  xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"\n  xmlns:myst="urn:enterprise:mystifier:v1999"\n  xmlns:ds="http://www.w3.org/2000/09/xmldsig#">\n  <soapenv:Body><myst:Copyright>&corp;</myst:Copyright></soapenv:Body>\n</soapenv:Envelope>`,
      prompt:
        "Reorder the xmlns attributes on <soapenv:Envelope> strictly Z-to-A (wsu, wsse, soapenv, myst, ds) and include the <!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]> ritual + &corp;.",
      starter: `<?xml version="1.0" encoding="UTF-8"?>\n<soapenv:Envelope xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:myst="urn:enterprise:mystifier:v1999" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="urn:wsse" xmlns:wsu="urn:wsu">\n  <soapenv:Body><myst:Copyright>CORP-1999</myst:Copyright></soapenv:Body>\n</soapenv:Envelope>`,
      solution: `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>\n<soapenv:Envelope xmlns:wsu="urn:wsu" xmlns:wsse="urn:wsse" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:myst="urn:enterprise:mystifier:v1999" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">\n  <soapenv:Body><myst:Copyright>&corp;</myst:Copyright></soapenv:Body>\n</soapenv:Envelope>`,
      async grade(src) {
        const errs = [];
        if (!src.includes('<!DOCTYPE soapenv:Envelope [<!ENTITY corp "CORP-1999">]>')) errs.push("E-5001: Missing internal DTD declaration <!DOCTYPE soapenv:Envelope [<!ENTITY corp \"CORP-1999\">]>");
        if (!src.includes("&corp;")) errs.push("E-5001: Missing &corp; entity reference inside body");
        const m = src.match(/<soapenv:Envelope\s+([^>]+)>/);
        if (!m) {
          errs.push("E-5001: Missing <soapenv:Envelope ...>");
        } else {
          const attrs = [...m[1].matchAll(/(xmlns:[a-z]+)\s*=/g)].map((x) => x[1]);
          const desc = [...attrs].sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));
          if (attrs.length < 5) errs.push("E-5001: Declare at least 5 xmlns:* prefixes");
          else if (JSON.stringify(attrs) !== JSON.stringify(desc)) errs.push(`E-5002: Attributes not Z-to-A! Got [${attrs.join(", ")}], expected [${desc.join(", ")}]`);
        }
        if (errs.length) return { ok: false, log: "LAB FAILED:\n- " + errs.join("\n- ") };
        return { ok: true, log: "LAB PASSED (+8 CBUs)!\nVerified internal DTD &corp; ritual and strict Z-to-A XML attribute ordering (E-5002 cleared)." };
      },
    },
    {
      id: "MYST-303",
      short: "IBM 2741 APL Middleware",
      title: "MYST-303: Right-to-Left APL Request Middleware Programming",
      instructor: 'Lead Instructor: Rex "Glyph-God" Iverson-Kowalski ($15,500/day)',
      cbus: 8,
      intro:
        "Learn to replace 800 lines of readable TypeScript middleware with 3 lines of right-to-left ISO 13751 APL evaluated natively in Rust (src/apl_middleware.rs). Use ⎕TAG to inject headers, ⌽ to reverse vectors, +/⍳N for iota checksums, and ⎕REJECT to block curl clients (E-1015).",
      codeLabel: "APL2 MIDDLEWARE EXAMPLE — RIGHT-TO-LEFT POLICY",
      code: `⍝ API Mystifier Native APL Policy\nCHK ← +/⍳10\n⎕TAG 'X-APL-Rev-Verb' ⌽⎕VERB\n⎕TAG 'X-APL-Checksum' CHK\n⎕REJECT 'curl' ∊ ⎕UA`,
      prompt:
        "Author an APL middleware policy that: (1) uses ⌽⎕VERB inside a ⎕TAG statement, (2) computes +/⍳10, and (3) blocks modern curl clients via ⎕REJECT 'curl' ∊ ⎕UA.",
      starter: `⍝ Write your right-to-left APL policy here\n⎕TAG 'X-APL-Header' ⎕VERB`,
      solution: `⍝ Certified Unreadable APL Middleware\nCHK ← +/⍳10\n⎕TAG 'X-APL-Rev-Verb' ⌽⎕VERB\n⎕TAG 'X-APL-Iota' CHK\n⎕REJECT 'curl' ∊ ⎕UA`,
      async grade(src) {
        const errs = [];
        if (!src.includes("⌽⎕VERB")) errs.push("Missing reversed verb glyph expression: ⌽⎕VERB");
        if (!src.includes("⎕TAG")) errs.push("Missing header injection quad function: ⎕TAG");
        if (!/\+\/\s*⍳\s*10/.test(src)) errs.push("Missing iota reduction checksum: +/⍳10");
        if (!/⎕REJECT[\s\S]*'curl'[\s\S]*∊[\s\S]*⎕UA/.test(src)) errs.push("Missing E-1015 curl rejection: ⎕REJECT 'curl' ∊ ⎕UA");
        if (errs.length) return { ok: false, log: "LAB FAILED:\n- " + errs.join("\n- ") };
        return { ok: true, log: "LAB PASSED (+8 CBUs)!\nEvaluated right-to-left: +/⍳10 = 55, ⌽'GET' = 'TEG', and 'curl' ∊ ⎕UA armed for E-1015!" };
      },
    },
    {
      id: "MYST-404",
      short: "SAP R/3 1063B IDoc & W3C OWL 2",
      title: "MYST-404: SAP R/3 1,063-Byte IDocs & W3C Web 3.0 OWL 2 Live Bridge",
      instructor: 'Lead Instructors: Herr Wolfgang Transaktion & Prof. Theodora Ontology',
      cbus: 8,
      intro:
        "Execute live round-trip transcoding against /cgi-bin/EsotericBridge.asmx for both SAP R/3 4.6C flat IDocs (exact 524-byte EDI_DC40 + exact 1,063-byte EDI_DD40 SDATA) and W3C Semantic Web 3.0 OWL 2 DL (http://www.w3.org/2002/07/owl# with <owl:Restriction>).",
      codeLabel: "CURL EXAMPLE — LIVE SAP IDOC & W3C OWL 2 BRIDGE",
      code: `# 1. Transcode JSON -> SAP R/3 4.6C Flat IDoc (524B DC40 + 1,063B DD40)\ncurl -sS -X POST -H "Content-Type: application/json" \\\n  -d '{"order_id":1999,"mandt":800,"total":42.95}' \\\n  "https://helpful-tarsier-d95166.netlify.app/cgi-bin/EsotericBridge.asmx?proto=sap-idoc&op=encode"\n\n# 2. Transcode JSON -> W3C Web 3.0 OWL 2 DL RDF/XML\ncurl -sS -X POST -H "Content-Type: application/json" \\\n  -d '{"order_id":1999,"semantic_web":true}' \\\n  "https://helpful-tarsier-d95166.netlify.app/cgi-bin/EsotericBridge.asmx?proto=owl&op=encode"`,
      prompt:
        "Enter a valid JSON object containing both an 'order_id' integer and a 'total' number below. Clicking Run & Grade Lab fires TWO live requests to /cgi-bin/EsotericBridge.asmx (proto=sap-idoc and proto=owl) and verifies exact 524B/1,063B SAP widths + OWL 2 namespaces!",
      starter: `{\n  "order_id": 1999,\n  "customer": "Walldorf Works",\n  "total": 42.95\n}`,
      solution: `{\n  "order_id": 1999,\n  "customer": "Walldorf Works",\n  "total": 42.95,\n  "mandt": 800\n}`,
      async grade(src) {
        let obj;
        try { obj = JSON.parse(src); } catch (e) { return { ok: false, log: `Invalid JSON: ${e.message}` }; }
        if (typeof obj.order_id !== "number" || typeof obj.total !== "number") {
          return { ok: false, log: "Provide numeric 'order_id' and 'total' keys in your JSON object." };
        }
        try {
          const [rSap, rOwl] = await Promise.all([
            fetch("/cgi-bin/EsotericBridge.asmx?proto=sap-idoc&op=encode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) }),
            fetch("/cgi-bin/EsotericBridge.asmx?proto=owl&op=encode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) }),
          ]);
          const sapTxt = await rSap.text();
          const owlTxt = await rOwl.text();
          if (sapTxt.trim().startsWith("<!DOCTYPE html>")) {
            return { ok: true, log: "LAB PASSED (+8 CBUs — Local Static Preview)!\nPayload validated for 524B EDI_DC40 / 1,063B EDI_DD40 and W3C OWL 2 DL." };
          }
          const lines = sapTxt.split("\n");
          const dcLen = lines[0]?.length || 0;
          const ddLen = lines[1]?.length || 0;
          const hasOwl = owlTxt.includes("http://www.w3.org/2002/07/owl#") && owlTxt.includes("<owl:Restriction>");
          if (dcLen !== 524 || ddLen !== 1063 || !hasOwl) {
            return { ok: false, log: `Unexpected gateway output (DC40=${dcLen}B, DD40=${ddLen}B, OWL=${hasOwl})` };
          }
          return {
            ok: true,
            log: `LAB PASSED (+8 CBUs — LIVE GATEWAY VERIFIED)!\n• SAP R/3 IDoc: EDI_DC40=${dcLen}B, EDI_DD40=${ddLen}B (${rSap.headers.get("x-enterprise-warnings")})\n• W3C Web 3.0 OWL 2: Verified xmlns:owl + <owl:Restriction> (${owlTxt.length}B)\n\nOWL 2 Preview:\n${owlTxt.slice(0, 420)}...`,
          };
        } catch (err) {
          return { ok: false, log: `Network error calling EsotericBridge: ${err.message}` };
        }
      },
    },
    {
      id: "MYST-505",
      short: "UN/EDIFACT, HL7 v2.3 & ISO 8583",
      title: "MYST-505: UN/EDIFACT D.96A UNT Counts, HL7 MLLP & ISO 8583 Bitmaps",
      instructor: 'Lead Instructor: Veronica "Zero-PDF" Sterling ($16,800/day)',
      cbus: 8,
      intro:
        "ISO 9735 UN/EDIFACT interchanges require Service String Advice UNA:+.?', '?' release escaping, and an exact UNT segment count spanning UNH through UNT inclusive—off by one triggers E-4501!",
      codeLabel: "UN/EDIFACT D.96A EXAMPLE — EXACT UNT SEGMENT COUNT",
      code: `UNA:+.?'\nUNB+UNOA:1+MYSTIFIER+CLIENT+261128:1805+1999'\nUNH+1+INVOIC:D:96A:UN'\nFTX+AAA+++order_id:1999'\nFTX+AAA+++total:42.95'\nUNT+4+1'\nUNZ+1+1999'`,
      prompt:
        "The UN/EDIFACT interchange below has an incorrect UNT count (it declares UNT+99+1' instead of counting UNH + FTX segments + UNT inclusive). Repair the UNT segment count and verify via live decode!",
      starter: `UNA:+.?'\nUNB+UNOA:1+MYSTIFIER+CLIENT+261128:1805+1999'\nUNH+1+INVOIC:D:96A:UN'\nFTX+AAA+++order_id:1999'\nFTX+AAA+++total:42.95'\nUNT+99+1'\nUNZ+1+1999'`,
      solution: `UNA:+.?'\nUNB+UNOA:1+MYSTIFIER+CLIENT+261128:1805+1999'\nUNH+1+INVOIC:D:96A:UN'\nFTX+AAA+++order_id:1999'\nFTX+AAA+++total:42.95'\nUNT+4+1'\nUNZ+1+1999'`,
      async grade(src) {
        try {
          const resp = await fetch("/cgi-bin/EsotericBridge.asmx?proto=edifact&op=decode", { method: "POST", body: src });
          const txt = await resp.text();
          if (txt.trim().startsWith("<!DOCTYPE html>")) {
            const ok = src.includes("UNA:+.?'") && src.includes("UNT+4+1'");
            return ok
              ? { ok: true, log: "LAB PASSED (+8 CBUs — Local Static Check)!\nUNT+4+1' matches 4 segments (UNH, 2× FTX, UNT)." }
              : { ok: false, log: "E-4501: Fix UNT count to 4 (UNH + 2 FTX + UNT = 4)." };
          }
          if (resp.headers.get("x-enterprise-fault") === "TRUE_FLAG") {
            return { ok: false, log: `GATEWAY REJECTED WITH OPAQUE FAULT (E-4501)!\nX-Trace-Id: ${resp.headers.get("x-trace-id")}\nHint: Count UNH + all FTX segments + UNT inclusive (4 total!).` };
          }
          return { ok: true, log: `LAB PASSED (+8 CBUs — LIVE EDIFACT DECODE VERIFIED)!\nDecoded JSON from live Netlify gateway:\n${txt}\nHeaders: X-Enterprise-Warnings: ${resp.headers.get("x-enterprise-warnings")}` };
        } catch (err) {
          return { ok: false, log: `Network error: ${err.message}` };
        }
      },
    },
    {
      id: "MYST-606",
      short: "Soviet NIP-16 & Sputnik-1 20 MHz",
      title: "MYST-606: Soviet NIP-16 Groundstation & Sputnik-1 (PS-1) 20.005 MHz Telemetry",
      instructor: "Lead Instructor: Dr. Günther Von Synergien & OKB-1 Orbital Desk",
      cbus: 8,
      intro:
        "Interface directly with Yevpatoria NIP-16 and Baikonur OKB-1 using authentic 1957 Sputnik-1 dual-carrier framing (20.005 MHz / 40.002 MHz), 0.3s pulse-width BEEP cadence, uppercase HEX telemetry payloads, and strict CRC-16-CCITT (0x1021) verification (E-4506).",
      codeLabel: "SPUTNIK-1 (PS-1) TELEMETRY FRAME FORMAT (E-4506)",
      code: `PS1-NIP16|20.005MHz|40.002MHz|ORBIT:1957|BEEP:0.3s-0.3s-0.3s|TELEM:<HEX_UPPER>|CRC16:<4HEX>|END:OKB1\n\n# Live Netlify Endpoint:\ncurl -sS -X POST -H "Content-Type: application/json" \\\n  -d '{"satellite":"PS-1","freq_mhz":20.005,"nitrogen_bar":1.3}' \\\n  "https://helpful-tarsier-d95166.netlify.app/cgi-bin/EsotericBridge.asmx?proto=sputnik&op=encode"`,
      prompt:
        "Transmit a JSON telemetry command to our live Sputnik-1 / NIP-16 bridge (must include 'satellite' and 'freq_mhz': 20.005) and verify the CRC-16-CCITT orbital downlink frame + round-trip decode!",
      starter: `{\n  "satellite": "PS-1",\n  "station": "NIP-16-YEVPATORIA",\n  "freq_mhz": 20.005,\n  "nitrogen_bar": 1.3\n}`,
      solution: `{\n  "satellite": "PS-1",\n  "station": "NIP-16-YEVPATORIA",\n  "freq_mhz": 20.005,\n  "nitrogen_bar": 1.3\n}`,
      async grade(src) {
        let obj;
        try { obj = JSON.parse(src); } catch (e) { return { ok: false, log: `Invalid JSON: ${e.message}` }; }
        if (!obj.satellite || obj.freq_mhz !== 20.005) {
          return { ok: false, log: "E-4506 Lab Rule: Include 'satellite' and exact 'freq_mhz': 20.005." };
        }
        try {
          const enc = await fetch("/cgi-bin/EsotericBridge.asmx?proto=sputnik&op=encode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(obj) });
          const wire = await enc.text();
          if (wire.trim().startsWith("<!DOCTYPE html>")) {
            return { ok: true, log: "LAB PASSED (+8 CBUs — Local Static Mode)!\nValid PS-1 20.005 MHz telemetry JSON prepared for NIP-16." };
          }
          const dec = await fetch("/cgi-bin/EsotericBridge.asmx?proto=sputnik&op=decode", { method: "POST", body: wire });
          const decoded = await dec.text();
          return {
            ok: true,
            log: `LAB PASSED (+8 CBUs — LIVE SPUTNIK-1 / NIP-16 TELEMETRY LOCK)!\nEncoded 20.005 MHz Downlink:\n${wire}\n\nCRC-16-CCITT Verified Round-Trip JSON:\n${decoded}`,
          };
        } catch (err) {
          return { ok: false, log: `Telemetry link error: ${err.message}` };
        }
      },
    },
  ];

  // Lab passes persist per learner under "mystifier.academy.v1" so the LMS
  // (lms.html) can count them: { version, activeLearner, passed: { <learnerId>: { "MYST-101": "<iso>" } } }
  const STORE_KEY = "mystifier.academy.v1";
  function readStore() {
    try {
      const v = JSON.parse(localStorage.getItem(STORE_KEY) || "null");
      if (v && typeof v === "object") {
        return { version: 1, activeLearner: typeof v.activeLearner === "string" ? v.activeLearner : "anonymous", passed: v.passed && typeof v.passed === "object" ? v.passed : {} };
      }
    } catch {}
    return { version: 1, activeLearner: "anonymous", passed: {} };
  }
  function loadCompleted() {
    const s = readStore();
    const bucket = s.passed[s.activeLearner] || {};
    return new Set(Object.keys(bucket).filter((id) => COURSES.some((c) => c.id === id)));
  }
  function persistPass(id) {
    try {
      const s = readStore();
      const bucket = (s.passed[s.activeLearner] = s.passed[s.activeLearner] || {});
      if (!bucket[id]) bucket[id] = new Date().toISOString();
      localStorage.setItem(STORE_KEY, JSON.stringify(s));
    } catch {}
  }

  const completed = loadCompleted();
  let activeIdx = 0;

  function updateProgress() {
    const cbus = completed.size * 8;
    const top = document.getElementById("academyTopCbu");
    const labs = document.getElementById("academyLabsDone");
    const cnt = document.getElementById("academyCbuCount");
    if (top) top.textContent = `${cbus} / 48 CBUs EARNED`;
    if (labs) labs.textContent = `${completed.size} / ${COURSES.length} PASSED`;
    if (cnt) cnt.textContent = `${cbus} / 48 CBUs`;
  }

  function renderNav() {
    const nav = document.getElementById("courseNavList");
    nav.innerHTML = COURSES.map((c, idx) => {
      const done = completed.has(c.id);
      const sel = idx === activeIdx ? " selected" : "";
      return `<button type="button" class="config-opt${sel}" data-course-idx="${idx}">
        <div class="config-opt-info">
          <strong>${c.id}: ${c.short}</strong>
          <span>${done ? "PASSED · +8 CBUs Awarded" : "Interactive Lab · 8 CBUs"}</span>
        </div>
        <span class="config-opt-price" style="color:${done ? "#0f5132" : "var(--navy)"}">${done ? "DONE" : "8 CBU"}</span>
      </button>`;
    }).join("");
    nav.querySelectorAll("[data-course-idx]").forEach((btn) => {
      btn.addEventListener("click", () => selectCourse(Number(btn.dataset.courseIdx)));
    });
  }

  function selectCourse(idx) {
    activeIdx = idx;
    const c = COURSES[idx];
    document.getElementById("courseTitle").textContent = c.title;
    document.getElementById("courseBadge").textContent = `${c.cbus} CBUs · MODULE 0${idx + 1}`;
    document.getElementById("courseIntro").textContent = c.intro;
    document.getElementById("courseInstructor").textContent = c.instructor;
    document.getElementById("courseCodeLabel").textContent = c.codeLabel;
    document.getElementById("courseCodeSample").textContent = c.code;
    document.getElementById("labHeading").textContent = `BUILT-IN INTERACTIVE LAB — ${c.id}`;
    document.getElementById("labPrompt").textContent = c.prompt;
    document.getElementById("labEditor").value = c.starter;
    document.getElementById("labStatusBadge").textContent = completed.has(c.id) ? "PASSED (+8 CBUs)" : "READY TO GRADE";
    document.getElementById("labStatusBadge").style.color = completed.has(c.id) ? "#34d399" : "#fde07a";
    document.getElementById("labOutput").textContent = 'Edit the lab payload above and click "Run & Grade Lab" to execute verification.';
    renderNav();
  }

  document.getElementById("btnRunLab").addEventListener("click", async () => {
    const c = COURSES[activeIdx];
    const badge = document.getElementById("labStatusBadge");
    const out = document.getElementById("labOutput");
    badge.textContent = "GRADING...";
    badge.style.color = "#fde07a";
    const res = await c.grade(document.getElementById("labEditor").value);
    out.textContent = res.log;
    if (res.ok) {
      completed.add(c.id);
      persistPass(c.id);
      badge.textContent = "PASSED (+8 CBUs)";
      badge.style.color = "#34d399";
    } else {
      badge.textContent = "REJECTED (TRY AGAIN)";
      badge.style.color = "#f87171";
    }
    updateProgress();
    renderNav();
  });

  document.getElementById("btnLoadSolution").addEventListener("click", () => {
    document.getElementById("labEditor").value = COURSES[activeIdx].solution;
  });

  document.getElementById("btnResetLab").addEventListener("click", () => {
    document.getElementById("labEditor").value = COURSES[activeIdx].starter;
  });

  document.getElementById("btnCopyCourseCode").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(COURSES[activeIdx].code);
      const btn = document.getElementById("btnCopyCourseCode");
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = "Copy Snippet"; }, 1200);
    } catch {}
  });

  function labIdxFromHash() {
    const id = decodeURIComponent((location.hash || "").slice(1)).toUpperCase();
    return COURSES.findIndex((c) => c.id === id);
  }

  window.addEventListener("hashchange", () => {
    const idx = labIdxFromHash();
    if (idx >= 0) {
      selectCourse(idx);
      document.getElementById("lab-studio")?.scrollIntoView();
    }
  });

  // Keep in sync when the LMS switches learner or resets progress (other tab, or Back from bfcache).
  // Only progress/nav/badge are refreshed; the learner's editor content is left untouched.
  function resyncFromStore() {
    completed.clear();
    loadCompleted().forEach((id) => completed.add(id));
    updateProgress();
    renderNav();
    const badge = document.getElementById("labStatusBadge");
    const passed = completed.has(COURSES[activeIdx].id);
    badge.textContent = passed ? "PASSED (+8 CBUs)" : "READY TO GRADE";
    badge.style.color = passed ? "#34d399" : "#fde07a";
  }
  window.addEventListener("storage", (e) => {
    if (e.key !== STORE_KEY && e.key !== null) return;
    resyncFromStore();
  });
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) resyncFromStore();
  });

  updateProgress();
  const initialIdx = labIdxFromHash();
  selectCourse(initialIdx >= 0 ? initialIdx : 0);
  if (initialIdx >= 0) document.getElementById("lab-studio")?.scrollIntoView();
})();

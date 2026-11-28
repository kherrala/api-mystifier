(() => {
  const VOLUMES = [
    {
      vol: "VOL I",
      cat: "legal",
      start: 1,
      end: 38,
      title: "Systematic Description of Envisaged Processing Operations (GDPR Art. 35(7)(a))",
      desc: "Data flow diagrams across /cgi-bin/GatewayServlet.asmx, EsotericBridge.asmx (UN/EDIFACT, HL7 v2.3 MLLP, ISO 8583, W3C OWL 2, SAP R/3 1,063B IDoc), Stacked-BOM memory lifetimes, and 9-track magnetic tape vaulting in Kouvola, Finland (EEA).",
      risk: "LOW (DOCUMENTED)",
    },
    {
      vol: "VOL II",
      cat: "legal",
      start: 39,
      end: 74,
      title: "Necessity, Proportionality & Data Minimization Assessment (GDPR Art. 5 & Art. 35(7)(b))",
      desc: "Formal justification for 18.4x SOAP wire expansion, mandatory 9x9 Sudoku human-aptitude verification, and strict rejection of un-BOMmed UTF-8 or RFC 8259 JSON payloads.",
      risk: "LOW (PROPORTIONATE)",
    },
    {
      vol: "VOL III",
      cat: "legal",
      start: 75,
      end: 118,
      title: "Schrems II Transfer Impact Assessment (TIA) & EU SCCs 2021/914 (Modules 2 & 3)",
      desc: "EDPB Recommendations 01/2020 supplementary measures: outer pure-Rust Ring-LWE (q=3329) lattice encryption shielding 1989 MD2/MD4 digests from foreign FISA 702 & 2040 quantum interception, plus EEA-only Kouvola physical tape custody.",
      risk: "LOW (EEA + RLWE)",
    },
    {
      vol: "VOL IV",
      cat: "risk",
      start: 119,
      end: 146,
      title: "Risk Assessment Matrix — Scenarios RS-01 through RS-24 (Wire, Encoding & Session Threats)",
      desc: "Likelihood × Severity scoring for XXE injection (mitigated: zero external DTD resolution), nonce replay (E-5003), spontaneous session evaporation (E-6003), and Fibonacci lockout amplification (E-7001).",
      risk: "MITIGATED",
    },
    {
      vol: "VOL V",
      cat: "risk",
      start: 147,
      end: 162,
      title: "Risk Assessment Matrix — Scenarios RS-25 through RS-48 (HL7 Clinical, ISO 8583 & SAP IDoc)",
      desc: "Special-category Art. 9 health data handling inside HL7 v2.3 MLLP ZMY segments (E-4502), financial cardholder PAN masking in ISO 8583 Field 2 (E-4503), and 1,063-byte SAP EDI_DD40 SDATA boundary enforcement (E-4505).",
      risk: "MITIGATED",
    },
    {
      vol: "VOL VI",
      cat: "risk",
      start: 163,
      end: 192,
      title: "Technical & Organizational Measures (TOMs — GDPR Art. 32 & ISO/IEC 27701 Annexes)",
      desc: "Zero-external-crate Rust memory safety, constant-time HMAC comparison, physical brass Level 5 rack keylocks, 15 mK cryostat monitoring, and mandatory Group 3 Facsimile EBCDIC-037 DSAR authentication.",
      risk: "CERTIFIED",
    },
    {
      vol: "VOL VII",
      cat: "dpo",
      start: 193,
      end: 204,
      title: "Data Subject Rights Workflow (Art. 15–22) & Write-Only 9-Track Tape Erasure Exceptions",
      desc: "Procedure for triplicated Group 3 Facsimile GDPR erasure requests encoded in IBM CP037 with valid Luhn batch control total and single-use 9x9 Sudoku proof.",
      risk: "VERIFIED",
    },
    {
      vol: "VOL VIII",
      cat: "dpo",
      start: 205,
      end: 214,
      title: "DPO Consultation Opinion (Art. 35(2)), Art. 36 Supervisory Authority Annex & Sign-Off",
      desc: "Formal written opinion of the EEA Data Protection Officer (Kouvola, Finland), German Works Council (Betriebsrat) briefing appendix, subprocessor register, and annual Platinum Care review schedule.",
      risk: "DPO SIGNED",
    },
  ];

  function findVolume(page) {
    return VOLUMES.find((v) => page >= v.start && page <= v.end) || VOLUMES[0];
  }

  function renderPageText(page) {
    const p = Math.min(214, Math.max(1, Number(page) || 1));
    const v = findVolume(p);
    const secIdx = p - v.start + 1;
    const totalVolPages = v.end - v.start + 1;
    const riskId = `RS-${String(((p * 7) % 48) + 1).padStart(2, "0")}`;
    const artNum = [5, 6, 9, 15, 17, 25, 28, 30, 32, 33, 35, 36, 44, 46][p % 14];

    return [
      `================================================================================`,
      `API MYSTIFIER™ CORPORATION — EUROPEAN DATA PROTECTION OFFICE (EEA)`,
      `DOCUMENT: DPIA-EU-2026-V4.2   |   REGULATION (EU) 2016/679 (GDPR ART. 35)`,
      `PAGE ${String(p).padStart(3, "0")} OF 214  |  ${v.vol} (Section ${secIdx}/${totalVolPages})  |  CLASSIFICATION: ENTERPRISE AUDIT`,
      `================================================================================`,
      ``,
      `VOLUME TITLE : ${v.title}`,
      `GDPR ANCHOR  : Article ${artNum} · EDPB Guidelines WP248 rev.01 · Schrems II (C-311/18)`,
      `CONTROL REF  : CTRL-EU-${String(p).padStart(3, "0")} · Risk Scenario ${riskId} · Residual Status: ${v.risk}`,
      ``,
      `1. REGULATORY SCOPE & FACTUAL ASSESSMENT (PAGE ${p} CLAUSE)`,
      `   ${v.desc}`,
      ``,
      `2. TECHNICAL VERIFICATION & MAINFRAME SAFEGUARDS`,
      `   - Transport Layer  : Pure-Rust Ring-LWE KEM (Z_3329[X]/(X^256+1)) + Edge X25519MLKEM768`,
      `   - Inner Integrity  : Authentic RFC 1319 MD2 + RFC 1320 MD4 + Exc-C14N XML-DSig`,
      `   - Wire Protocols   : 12-NS SOAP, JSN-99, UN/EDIFACT D.96A, HL7 v2.3 MLLP, ISO 8583,`,
      `                        W3C Semantic Web 3.0 OWL 2 DL, and SAP R/3 1,063-Byte IDocs`,
      `   - Trace Retention  : Volatile RAM max 3 lookups -> Write-Only 1600 BPI 9-Track Tape`,
      `                        archived at Sub-Basement 4B, Kouvola Mainframe Park, Finland (EEA)`,
      ``,
      `3. PROPORTIONALITY & DATA SUBJECT RIGHTS ATTESTATION`,
      `   All Art. 15-22 data subject inquiries (access, rectification, erasure, portability)`,
      `   are processed strictly upon receipt of triplicated IBM EBCDIC-037 Group 3 Facsimile`,
      `   accompanied by a compliant Luhn batch control total and pipe-delimited 9x9 Sudoku.`,
      `   No external crates, third-party ad trackers, or payment card numbers are processed.`,
      ``,
      `4. DPO SIGN-OFF STAMP`,
      `   Reviewed by: Office of the EEA Data Protection Officer (kyosti.herrala@gmail.com)`,
      `   Next Mandatory Review: December 31, 2027 (Included in MystifierCare+™ Platinum)`,
      `   Checksum Anchor: MD4-EU-DPIA-P${String(p).padStart(3, "0")}-1999-VERIFIED`,
      `---------------------------------- END OF PAGE ${p} / 214 ----------------------------------`,
    ].join("\n");
  }

  let activeVol = "all";
  let currentPage = 1;

  function renderTable() {
    const q = (document.getElementById("dpiaSearch")?.value || "").trim().toLowerCase();
    const tbody = document.getElementById("dpiaTableBody");
    const rows = VOLUMES.filter((v) => {
      if (activeVol !== "all" && v.cat !== activeVol) return false;
      if (!q) return true;
      return `${v.vol} ${v.title} ${v.desc} ${v.risk}`.toLowerCase().includes(q);
    });
    tbody.innerHTML = rows
      .map(
        (v) => `<tr>
          <td><code>${v.vol}</code></td>
          <td><code>pp. ${v.start}–${v.end}</code></td>
          <td><strong>${v.title}</strong><br/><span class="cat-desc">${v.desc}</span></td>
          <td><span class="badge-pass">${v.risk}</span></td>
        </tr>`
      )
      .join("");
  }

  function showPage(p) {
    currentPage = Math.min(214, Math.max(1, Number(p) || 1));
    const v = findVolume(currentPage);
    document.getElementById("dpiaPageInput").value = String(currentPage);
    document.getElementById("dpiaPageHeader").textContent = `PAGE ${currentPage} OF 214 — ${v.vol}: ${v.title.toUpperCase()}`;
    document.getElementById("dpiaPagePreview").textContent = renderPageText(currentPage);
  }

  function downloadFull214Pages() {
    const pages = [];
    for (let p = 1; p <= 214; p++) {
      pages.push(renderPageText(p));
    }
    const blob = new Blob([pages.join("\n\n\f\n\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "API-MYSTIFIER-EU-GDPR-ART35-DPIA-214-PAGES.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  document.querySelectorAll("[data-dpia-vol]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeVol = btn.dataset.dpiaVol;
      document.querySelectorAll("[data-dpia-vol]").forEach((b) => {
        const isAct = b === btn;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-selected", String(isAct));
      });
      renderTable();
    });
  });

  document.getElementById("dpiaSearch")?.addEventListener("input", renderTable);
  document.getElementById("dpiaPageInput")?.addEventListener("change", (e) => showPage(e.target.value));
  document.getElementById("btnDpiaPrev")?.addEventListener("click", () => showPage(currentPage - 1));
  document.getElementById("btnDpiaNext")?.addEventListener("click", () => showPage(currentPage + 1));
  document.getElementById("btnDownloadDpia")?.addEventListener("click", downloadFull214Pages);
  document.getElementById("btnDownloadDpia2")?.addEventListener("click", downloadFull214Pages);

  renderTable();
  showPage(1);
})();

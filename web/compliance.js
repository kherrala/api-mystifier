// Compliance Library: ISO/IEC 27001:2022 Statement of Applicability (all 93 Annex A controls)
// and the electronic & environmental documentation set for every hardware SKU.
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  const fmt = (n, d = 0) => Number(n).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });

  const FICTION_NOTE =
    "FICTIONAL DOCUMENT. Part of the API MYSTIFIER(TM) enterprise satire website. The products, test reports, " +
    "notified bodies and signatories named here do not exist. This is not a legal declaration of conformity.";

  function download(filename, text, type = "text/plain") {
    const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
    const a = Object.assign(document.createElement("a"), { href: url, download: filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  // ===========================================================================
  // 1. Statement of Applicability, ISO/IEC 27001:2022 Annex A
  //    status: I implemented · F implemented, evidence on fax · P partial · N planned · X excluded
  // ===========================================================================
  const STATUS = {
    I: { label: "Implemented", pill: "pill-ok" },
    F: { label: "Implemented (fax evidence)", pill: "pill-ok" },
    P: { label: "Partially implemented", pill: "pill-warn" },
    N: { label: "Planned", pill: "pill-warn" },
    X: { label: "Excluded", pill: "pill-err" },
  };
  const THEMES = { 5: "Organizational", 6: "People", 7: "Physical", 8: "Technological" };

  const SOA = [
    ["5.1", "Policies for information security", "F", "The Information Security Policy (88 pages, Form 88-A) is approved by the Change Advisory Board and re-faxed to every employee each quarter."],
    ["5.2", "Information security roles and responsibilities", "I", "Every role has a RACI chart; every RACI chart has an owner; the owner of the RACI chart owners is the CAB."],
    ["5.3", "Segregation of duties", "I", "The person who files Form 88-B may not approve it, read it, or be told what it said."],
    ["5.4", "Management responsibilities", "F", "Executives confirm their security responsibilities annually by signed fax with a wet-ink countersignature."],
    ["5.5", "Contact with authorities", "F", "Authority contact list maintained in Binder 3 of 6; contact is initiated by Group 3 fax only."],
    ["5.6", "Contact with special interest groups", "I", "Membership in the Legacy Friction Architects Guild and two mailing lists that ceased operation in 2003."],
    ["5.7", "Threat intelligence", "P", "Threat feeds are printed on greenbar paper daily; analysis begins once the stack exceeds 40 cm."],
    ["5.8", "Information security in project management", "I", "Every RUP inception phase includes a security artefact, and every SAFe PI includes a security retrospective about the artefact."],
    ["5.9", "Inventory of information and other associated assets", "F", "Asset register kept on 9-track tape and reconciled annually against the microfiche copy."],
    ["5.10", "Acceptable use of information and other associated assets", "I", "Acceptable Use Policy signed on hire; unacceptable use is defined as anything faster than the policy."],
    ["5.11", "Return of assets", "I", "Leavers return badges, binders and the brass keylock key; tape reels are returned by courier with a chain-of-custody slip."],
    ["5.12", "Classification of information", "I", "Four levels: Public, Internal, Confidential and Faxed. Faxed outranks Confidential."],
    ["5.13", "Labelling of information", "I", "Labels are applied to every payload as a UTF-8 BOM followed by an EBCDIC classification banner."],
    ["5.14", "Information transfer", "F", "Approved transfer channels: Group 3 fax, registered mail, and tape van. Email is accepted for scheduling the fax."],
    ["5.15", "Access control", "I", "Access requires a session lease obtained through the two-phase SYN-SESSION / ACK-SESSION handshake."],
    ["5.16", "Identity management", "I", "Identities are issued by the BunkerSign(TM) Legacy Root CA and renewed on Form 88-C."],
    ["5.17", "Authentication information", "I", "Secrets are compared in constant time. Their recovery procedure requires a notarised fax."],
    ["5.18", "Access rights", "I", "Access reviews are held quarterly in Bunker 4B; remote reviewers attend by speakerphone."],
    ["5.19", "Information security in supplier relationships", "I", "The proxy has zero external crates, which removes most suppliers from scope by construction."],
    ["5.20", "Addressing information security within supplier agreements", "F", "Supplier agreements include the Mainframe Enterprise Hostility Addendum (MEHA-1999.4)."],
    ["5.21", "Managing information security in the ICT supply chain", "I", "Zero-dependency Rust build: the software bill of materials fits on one index card."],
    ["5.22", "Monitoring, review and change management of supplier services", "P", "The three remaining suppliers (paper, toner, tape) are reviewed when they run out."],
    ["5.23", "Information security for use of cloud services", "X", "Excluded: no cloud services are used. Production runs in Sub-Basement 4B, which is below the clouds."],
    ["5.24", "Information security incident management planning and preparation", "F", "Incident Response Plan in Binder 5; the incident hotline is a fax number with a 14-day callback SLA."],
    ["5.25", "Assessment and decision on information security events", "I", "Every event receives an opaque Trace ID and is assessed after the third Trace Oracle lookup."],
    ["5.26", "Response to information security incidents", "I", "Responses follow the runbook; the runbook follows the CAB; the CAB meets on Thursdays."],
    ["5.27", "Learning from information security incidents", "I", "Lessons learned are published as LMS modules with mandatory re-certification."],
    ["5.28", "Collection of evidence", "F", "Evidence is spooled to magnetic tape after lookup #3 and sealed with a brass CAB wax seal."],
    ["5.29", "Information security during disruption", "I", "During disruption the gateway continues returning HTTP/1.0 200 OK, so no disruption is observable."],
    ["5.30", "ICT readiness for business continuity", "P", "Continuity site is Bunker 4C, currently used for binder overflow."],
    ["5.31", "Legal, statutory, regulatory and contractual requirements", "I", "Register of 14 legal articles, 18 US corporate ToS articles and a 214-page EU DPIA."],
    ["5.32", "Intellectual property rights", "I", "All software is first-party Rust; all jokes are first-party satire."],
    ["5.33", "Protection of records", "F", "Records retained for 99 years on microfiche, with a second copy on greenbar paper."],
    ["5.34", "Privacy and protection of PII", "I", "Covered by the 214-page DPIA; PII on the public sample gateway is prohibited by the legal terms."],
    ["5.35", "Independent review of information security", "N", "External Stage 1 audit not yet scheduled. The auditor's fax number has been located."],
    ["5.36", "Compliance with policies, rules and standards for information security", "I", "Compliance is checked by the Accreditation Chaplain during the annual binder census."],
    ["5.37", "Documented operating procedures", "F", "Six-volume 3-ring operating procedure set, SKU DOC-BIND-640, also sold to customers."],
    ["6.1", "Screening", "I", "Candidates are screened, including a proctored Sudoku proof-of-humanity."],
    ["6.2", "Terms and conditions of employment", "I", "Employment terms include the confidentiality clause and the obligation to answer the fax."],
    ["6.3", "Information security awareness, education and training", "I", "48 continuing education credits per year through the Middleware Academy and LMS."],
    ["6.4", "Disciplinary process", "I", "Documented process; the most severe sanction is reassignment to REST API maintenance."],
    ["6.5", "Responsibilities after termination or change of employment", "I", "Confidentiality obligations survive termination for 99 years, matching record retention."],
    ["6.6", "Confidentiality or non-disclosure agreements", "F", "NDAs are executed by fax and countersigned before the SOC 2 facsimile package is sent."],
    ["6.7", "Remote working", "X", "Excluded: remote working is not offered. Remote participation is limited to the speakerphone in PI Planning."],
    ["6.8", "Information security event reporting", "I", "Staff report events on Form 88-E; the form itself is an event and is reported on Form 88-E."],
    ["7.1", "Physical security perimeters", "I", "Perimeter: Kouvola Mainframe Park fence, Sub-Basement 4B blast door, and a second blast door for the binders."],
    ["7.2", "Physical entry", "I", "Entry by badge and brass keylock; visitors sign the ledger in ink."],
    ["7.3", "Securing offices, rooms and facilities", "I", "Offices are underground. Windows have been addressed by not having any."],
    ["7.4", "Physical security monitoring", "P", "CCTV records to VHS; tapes are rotated weekly and reviewed when someone has a VCR."],
    ["7.5", "Protecting against physical and environmental threats", "I", "Flood, fire and EMP risk assessed; the tape vault is rated for all three and for regret."],
    ["7.6", "Working in secure areas", "I", "Secure-area rules posted at the blast door in English, Finnish and EBCDIC."],
    ["7.7", "Clear desk and clear screen", "P", "Desks are clear; binders are stored on the floor. Green-screen terminals blank after 15 minutes."],
    ["7.8", "Equipment siting and protection", "I", "Rack appliances sited per the Hardware Compliance Library below, away from the cryostat exhaust."],
    ["7.9", "Security of assets off-premises", "I", "Assets leave the bunker only in the tape van, accompanied by a courier and a clipboard."],
    ["7.10", "Storage media", "F", "Media handled per SKU TAPE-REEL-1600 storage conditions (18-22 C, 40-60 % RH); disposals are logged by fax."],
    ["7.11", "Supporting utilities", "I", "Dual mains feeds, a diesel generator, and a VRLA battery bank for the Q-TAPE-3329 cryocooler."],
    ["7.12", "Cabling security", "I", "Power and data cabling segregated; audiophile interconnects are installed in the listening direction."],
    ["7.13", "Equipment maintenance", "I", "Maintenance per manufacturer MTBF data in the Hardware Compliance Library."],
    ["7.14", "Secure disposal or re-use of equipment", "I", "Media degaussed, then shredded, then the shreds are archived. WEEE take-back for appliances."],
    ["8.1", "User endpoint devices", "I", "Endpoints are TYPE-APL-1979 keyboards and green-screen terminals; neither runs a browser."],
    ["8.2", "Privileged access rights", "I", "Cruelty Level 5 requires the physical brass keylock on the MYSTIFIER-9000 appliance."],
    ["8.3", "Information access restriction", "I", "Error details are restricted to opaque Trace IDs; even administrators must query the Trace Oracle."],
    ["8.4", "Access to source code", "I", "Source code access is role-based; the code has zero external dependencies to restrict access to."],
    ["8.5", "Secure authentication", "I", "Session leases, HMAC request signing with constant-time verification, and hybrid post-quantum TLS."],
    ["8.6", "Capacity management", "I", "Capacity managed by the Fibonacci rate limiter, which manages demand by discouraging it."],
    ["8.7", "Protection against malware", "I", "Payloads are canonicalised and XXE-safe parsed. Malware that survives the Sudoku proof is considered a customer."],
    ["8.8", "Management of technical vulnerabilities", "I", "Zero supply-chain CVEs: there is no supply chain. Penetration tests are blocked by E-6502."],
    ["8.9", "Configuration management", "I", "Configuration changes require CAB approval and a matching entry on Form 88-B."],
    ["8.10", "Information deletion", "P", "Deletion is supported. Tape copies made after lookup #3 are retained per control 5.33."],
    ["8.11", "Data masking", "I", "Data is masked as Base32 inside Base64 inside a CDATA section, which also masks it from us."],
    ["8.12", "Data leakage prevention", "I", "Outbound fax lines filtered; the parallel-port BOM injector corrupts any accidental JSON."],
    ["8.13", "Information backup", "F", "Nightly backup to 1600 BPI 9-track tape; restores are requested by fax."],
    ["8.14", "Redundancy of information processing facilities", "P", "Redundant power and twin tape reels; a second bunker is planned (see 5.30)."],
    ["8.15", "Logging", "I", "Every Trace ID, envelope and BOM byte is persisted in the native XML database."],
    ["8.16", "Monitoring activities", "I", "90-day HTTP 200 OK telemetry published in the Trust Center."],
    ["8.17", "Clock synchronization", "I", "Clocks synchronised to a single stratum-1 source; promotional deadlines remain fixed at 1999-12-31 23:59:59 GMT."],
    ["8.18", "Use of privileged utility programs", "I", "Privileged utilities run only from the green-screen console in Bunker 4B."],
    ["8.19", "Installation of software on operational systems", "I", "Installations follow RUP transition phase sign-off; no package manager is present."],
    ["8.20", "Networks security", "I", "Network segments are separated by the FAX-GATEWAY-G3 and one very long ethernet cable."],
    ["8.21", "Security of network services", "I", "Network services specified in a WSDL 1.1 service contract."],
    ["8.22", "Segregation of networks", "I", "Production, test and the fax network are segregated; the fax network is the most trusted."],
    ["8.23", "Web filtering", "X", "Excluded: staff workstations have no web access. A printed digest of the web is distributed weekly."],
    ["8.24", "Use of cryptography", "I", "Ring-LWE q=3329 KEM alongside MD2 for backwards compatibility with 1989."],
    ["8.25", "Secure development life cycle", "I", "RUP phases synchronised across SAFe Agile Release Trains; see the Services methodology statement."],
    ["8.26", "Application security requirements", "I", "Requirements captured in use-case documents, each with an XML schema."],
    ["8.27", "Secure system architecture and engineering principles", "I", "Principle 1: the proxy must never be easier to call than the upstream."],
    ["8.28", "Secure coding", "I", "Rust, zero unsafe dependencies, clippy and rustfmt enforced in continuous integration."],
    ["8.29", "Security testing in development and acceptance", "I", "Integration tests cover rejection paths, Trace Oracle lookups and tape archival after lookup #3."],
    ["8.30", "Outsourced development", "X", "Excluded: no development is outsourced. Consultants advise; they are not permitted to type."],
    ["8.31", "Separation of development, test and production environments", "I", "Separate environments; production is the one in the bunker."],
    ["8.32", "Change management", "F", "All changes pass the Change Advisory Board; emergency changes pass it faster, on Wednesdays."],
    ["8.33", "Test information", "I", "Test data is synthetic; test fax numbers route to a thermal printer in the lab."],
    ["8.34", "Protection of information systems during audit testing", "N", "Audit testing procedures drafted; awaiting the audit (see 5.35)."],
  ];

  let soaTheme = "all";
  let soaStatus = "all";
  let soaQuery = "";

  function renderSoaSummary() {
    const count = (fn) => SOA.filter(fn).length;
    const applicable = count((c) => c[2] !== "X");
    const done = count((c) => c[2] === "I" || c[2] === "F");
    $("soaSummary").innerHTML = [
      ["Annex A controls", SOA.length],
      ["Applicable", applicable],
      ["Excluded (justified)", SOA.length - applicable],
      ["Implemented", done],
      ["Of which: evidence on fax", count((c) => c[2] === "F")],
      ["Partial or planned", count((c) => c[2] === "P" || c[2] === "N")],
    ].map(([k, v]) => `<div class="cmp-kpi"><strong>${v}</strong><span>${k}</span></div>`).join("");
  }

  function renderSoa() {
    const q = soaQuery.trim().toLowerCase();
    const rows = SOA.filter((c) =>
      (soaTheme === "all" || c[0].startsWith(`${soaTheme}.`)) &&
      (soaStatus === "all" || (soaStatus === "applicable" ? c[2] !== "X" : c[2] === soaStatus)) &&
      (!q || `${c[0]} ${c[1]} ${c[3]}`.toLowerCase().includes(q)));
    $("soaBody").innerHTML = rows.map(([id, title, st, why]) => `
      <tr>
        <td class="cmp-id">A.${esc(id)}</td>
        <td><strong>${esc(title)}</strong><span class="cmp-theme">${THEMES[id.split(".")[0]]}</span></td>
        <td>${st === "X" ? "No" : "Yes"}</td>
        <td><span class="pill ${STATUS[st].pill}">${STATUS[st].label}</span></td>
        <td>${esc(why)}</td>
      </tr>`).join("") || `<tr><td colspan="5">No controls match.</td></tr>`;
    $("soaCount").textContent = `${rows.length} of ${SOA.length} controls shown`;
  }

  function soaCsv() {
    const cell = (s) => `"${String(s).replace(/"/g, '""')}"`;
    const lines = [
      `# ${FICTION_NOTE}`,
      "# API MYSTIFIER(TM) Statement of Applicability, ISO/IEC 27001:2022 Annex A, document SOA-1999-27001 rev 0.93 DRAFT",
      ["Control", "Title", "Theme", "Applicable", "Status", "Justification"].map(cell).join(","),
      ...SOA.map(([id, title, st, why]) =>
        [`A.${id}`, title, THEMES[id.split(".")[0]], st === "X" ? "No" : "Yes", STATUS[st].label, why].map(cell).join(",")),
    ];
    download("SOA-1999-27001-rev0.93.csv", lines.join("\r\n"), "text/csv");
  }

  // ===========================================================================
  // 2. Hardware Compliance Library
  // ===========================================================================
  const MANUFACTURER = "API MYSTIFIER(TM) Oy, Sub-Basement 4B, Kouvola Mainframe Park, FI-45100 Kouvola, Finland";
  const SIGNATORY = "Head of Product Compliance & Thermal Paper (on behalf of the Change Advisory Board)";

  // kind: active = powered electronics · mains = mains cord set · signal = passive signal cable
  //       media = magnetic media (not EEE) · accessory = not EEE
  const PRODUCTS = [
    {
      sku: "Q-TAPE-3329", name: "Q-TAPE-3329(TM) Cryo Ring-LWE & 9-Track Archiver", kind: "active", group: "Appliances",
      power: { off: 412, idle: 1450, max: 3329 }, noise: 71, weight: 412, mtbf: 33290, pcf: 18400, emc: "A",
      battery: "48 V VRLA lead-acid bank (industrial battery, 2 x 24 V, 38 kg) for cryocooler ride-through",
      ecodesign: { reg: "(EU) 2019/424 data storage products", status: "Issued", note: "Classed as an online-3 storage product; idle state power declared at the cryostat's 15 mK base temperature." },
      sds: "Liquid helium-4 and liquid nitrogen pre-cool charge (cryogenic asphyxiation hazard, UN1963 / UN1977)",
      exemptions: ["6(c) lead as alloying element in copper (tape drive capstan)", "7(a) lead in high melting temperature solders (cryostat feedthroughs)"],
      svhc: "Lead (CAS 7439-92-1) in the VRLA battery bank, above 0.1 % w/w",
      packaging: "Oak crate 210 kg (FSC), 14 kg polystyrene peanuts, steel banding",
      special: "Cryogenic hazard: 180 L dewar. Do not install in rooms below 25 m3 without oxygen depletion monitoring.",
    },
    {
      sku: "ESB-9000-4U", name: "MYSTIFIER-9000(TM) 4U Rackmount XML Appliance", kind: "active", group: "Appliances",
      power: { off: 19.99, idle: 640, max: 1999 }, noise: 68, weight: 41, mtbf: 99999, pcf: 4120, emc: "A",
      battery: "CR2032 lithium coin cell (RTC)",
      ecodesign: { reg: "(EU) 2019/424 servers", status: "Under review", note: "PSU efficiency 61 % at 50 % load is below the 96 % titanium-era requirement; the CAB has been asked whether XML counts as useful work." },
      sds: null,
      exemptions: ["7(a) lead in high melting temperature solders", "Nixie tube cruelty gauges: exemption request 88-B filed for mercury vapour"],
      svhc: "None above 0.1 % w/w",
      packaging: "Double-wall corrugated board 6.2 kg, moulded pulp end caps, wooden pallet",
      special: "Brass keylock key ships separately by registered mail.",
    },
    {
      sku: "OWL-REAS-2U", name: "ONTOLOGY-2U(TM) W3C Web 3.0 OWL 2 Tableaux Reasoner", kind: "active", group: "Appliances",
      power: { off: 4.2, idle: 420, max: 1350 }, noise: 64, weight: 22, mtbf: 42001, pcf: 2870, emc: "A",
      battery: "CR2032 lithium coin cell (RTC)",
      ecodesign: { reg: "(EU) 2019/424 servers", status: "Issued", note: "Peak power is reached for 14 seconds during each HermiT consistency proof." },
      sds: null,
      exemptions: ["7(a) lead in high melting temperature solders"],
      svhc: "None above 0.1 % w/w",
      packaging: "Corrugated board 3.1 kg, recycled PET foam inserts",
      special: "Triple-graph LEDs are Risk Group 0 (exempt) per IEC 62471.",
    },
    {
      sku: "SUDOKU-HSM-81", name: "SUDOKU-HSM-81(TM) Proof-of-Humanity Accelerator", kind: "active", group: "Appliances",
      power: { off: 0.81, idle: 81, max: 729 }, noise: 39, weight: 8.1, mtbf: 81000, pcf: 810, emc: "A",
      battery: "Li-MnO2 3 V 1,200 mAh tamper-response cell (non-removable by design; removal zeroises the puzzle)",
      ecodesign: null, sds: null,
      exemptions: ["7(c)-I lead in glass of the 9x9 amber LED matrix"],
      svhc: "None above 0.1 % w/w",
      packaging: "Tamper-evident corrugated box 1.4 kg, hex-bolt key in sealed envelope",
      special: "Tamper hex bolts: opening the chassis voids the warranty and the Sudoku.",
    },
    {
      sku: "IDOC-PRT-1063", name: "SAP-IDOC-1063(TM) Tractor-Feed Greenbar Line Printer", kind: "active", group: "Appliances",
      power: { off: 0.5, idle: 96, max: 1063 }, noise: 98, weight: 96, mtbf: 10630, pcf: 1063, emc: "A",
      battery: null, ecodesign: null,
      sds: "Nylon fabric ink ribbon (black, oil-based ink)",
      exemptions: ["6(c) lead as alloying element in copper (print hammer bank)"],
      svhc: "None above 0.1 % w/w",
      packaging: "Wooden crate 28 kg, plus one starter box of 2,000 sheets greenbar paper",
      special: "Sound power 98 dB(A) while printing IDoc segments: hearing protection required within 1 m. Impact printer: no ozone emission.",
    },
    {
      sku: "FAX-SOC2-G3", name: "FAX-GATEWAY-G3(TM) Group 3 Compliance Transceiver", kind: "active", group: "Appliances",
      power: { off: 2.9, idle: 6.4, max: 64 }, noise: 52, weight: 6.4, mtbf: 64000, pcf: 96, emc: "B",
      battery: null,
      ecodesign: { reg: "(EU) 2023/826 off mode, standby and networked standby", status: "Under review", note: "Networked standby 2.9 W against a 2.0 W limit: the device must stay awake in case an auditor faxes." },
      sds: "Thermal paper rolls (bisphenol-free, compliant with REACH Annex XVII entry 66)",
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "Corrugated board 1.8 kg, 2 starter thermal rolls",
      special: "Analogue PSTN interface per ES 203 021. Handshake tones are audible by design.",
    },
    {
      sku: "TYPE-APL-1979", name: "TYPE-APL-1979(TM) Mechanical Middleware Keyboard", kind: "active", group: "Peripherals",
      power: { off: 0, idle: 0.5, max: 1.979 }, noise: 82, weight: 4.2, mtbf: 1979000, pcf: 19.79, emc: "B",
      battery: null, ecodesign: null, sds: null,
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "Corrugated board 0.9 kg, APL2 keycap legend card",
      special: "MTBF stated in keystrokes per buckling spring. Peak typing noise 82 dB(A) at 0.5 m.",
    },
    {
      sku: "CP037-DB25", name: "EBCDIC-037-PRO(TM) Parallel-Port BOM Injector", kind: "active", group: "Peripherals",
      power: { off: 0, idle: 0.3, max: 0.899 }, noise: 0, weight: 0.089, mtbf: 899000, pcf: 8.99, emc: "A",
      battery: null, ecodesign: null, sds: null,
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "Anti-static bag in a cardboard sleeve 0.04 kg",
      special: "Powered from the parallel port. Class A only: the unshielded DB-25 radiates EBCDIC near 4.77 MHz.",
    },
    {
      sku: "TAPE-REEL-1600", name: "Certified 1600 BPI 9-Track Magnetic Tape Vault (10-Pack)", kind: "media", group: "Media",
      power: null, noise: 0, weight: 9.5, mtbf: null, pcf: 11.99, emc: null,
      battery: null, ecodesign: null, sds: null,
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "10 plastic reel cases, write-protect rings, corrugated outer carton 0.7 kg",
      special: "Store at 18-22 C and 40-60 % RH, away from the Q-TAPE-3329 cryostat and strong magnetic fields.",
    },
    {
      sku: "HIFI-HDMI-8K", name: "PURE-OHM 8K(TM) Directional Audiophile HDMI Interconnect (1.5 m)", kind: "signal", group: "Audiophile",
      power: null, noise: 0, weight: 0.42, mtbf: null, pcf: 6.4, emc: null,
      battery: null, ecodesign: null, sds: null,
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "Walnut presentation box 0.9 kg, cotton gloves",
      special: "Directional: conductor drawn in one direction only. RoHS compliance is directionally neutral.",
    },
    {
      sku: "HIFI-HDMI-XML", name: "HDMI-XML 1999(TM) Schema-Validated Reference HDMI Cable (3 m)", kind: "signal", group: "Audiophile",
      power: null, noise: 0, weight: 0.61, mtbf: null, pcf: 7.9, emc: null,
      battery: null, ecodesign: null, sds: null,
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "Corrugated box 0.3 kg with printed XSD",
      special: "Each cable is validated against its XML schema before shipment; the schema is included on microfiche.",
    },
    {
      sku: "HIFI-PWR-SOV", name: "MAINS-SOVEREIGN(TM) Cryo-Treated Audiophile Power Cable (2 m)", kind: "mains", group: "Audiophile",
      power: null, noise: 0, weight: 1.9, mtbf: null, pcf: 14.2, emc: null,
      battery: null, ecodesign: null, sds: null,
      exemptions: ["6(c) lead as alloying element in copper (plug pins)"],
      svhc: "None above 0.1 % w/w",
      packaging: "Walnut presentation box 1.2 kg",
      special: "Cord set H05VV-F 3G1.5 to IEC 60320 C13 and CEE 7/7. Cryogenic treatment does not change the rating: 10 A 250 V.",
    },
    {
      sku: "HIFI-LIFT-4", name: "LEVITAS(TM) Ceramic Cable Elevators (Set of 4)", kind: "accessory", group: "Audiophile",
      power: null, noise: 0, weight: 0.8, mtbf: null, pcf: 3.1, emc: null,
      battery: null, ecodesign: null, sds: null,
      exemptions: [],
      svhc: "None above 0.1 % w/w",
      packaging: "Cardboard box 0.2 kg, felt pads",
      special: "Not electrical equipment. Declarations issued voluntarily for audiophile peace of mind.",
    },
  ];

  const isEee = (p) => p.kind !== "media" && p.kind !== "accessory";
  const hasMains = (p) => p.kind === "active" || p.kind === "mains";
  const NA = (why) => ({ status: "Not applicable", pill: "pill-na", why });

  // Each document: code, title, regulation, and applies(p) -> { status, pill, why, lines }
  const DOCS = [
    {
      code: "EUDOC", title: "EU Declaration of Conformity (CE)",
      reg: "LVD 2014/35/EU · EMC 2014/30/EU · RoHS 2011/65/EU as amended by (EU) 2015/863",
      applies: (p) => {
        if (!isEee(p)) return NA("Not electrical or electronic equipment; no CE marking applies.");
        const dirs = [hasMains(p) && "Low Voltage Directive 2014/35/EU", p.kind === "active" && "EMC Directive 2014/30/EU", "RoHS Directive 2011/65/EU and (EU) 2015/863"].filter(Boolean);
        return {
          status: "Issued", pill: "pill-ok", why: `Directives: ${dirs.length}`,
          lines: [
            `1. Product: ${p.name}, model ${p.sku}`,
            `2. Manufacturer: ${MANUFACTURER}`,
            "3. This declaration of conformity is issued under the sole responsibility of the manufacturer.",
            `4. Object of the declaration: ${p.name}, all serial numbers from 1999-0001.`,
            `5. The object of the declaration is in conformity with: ${dirs.join("; ")}.`,
            `6. Harmonised standards: ${[hasMains(p) && (p.kind === "mains" ? "EN 50525-2-11" : "EN IEC 62368-1:2020+A11:2020"), p.kind === "active" && `EN 55032:2015+A1:2020 Class ${p.emc}`, p.kind === "active" && "EN 55035:2017+A11:2020", "EN IEC 63000:2018"].filter(Boolean).join("; ")}`,
            "7. Notified body: not required (Module A, internal production control).",
            `8. Signed for and on behalf of the manufacturer: ${SIGNATORY}, Kouvola, 31 December 1999.`,
          ],
        };
      },
    },
    {
      code: "UKCA", title: "UK Declaration of Conformity (UKCA)",
      reg: "Electrical Equipment (Safety) Regs 2016 · EMC Regs 2016 · RoHS Regs 2012",
      applies: (p) => isEee(p)
        ? { status: "Issued (fax)", pill: "pill-ok", why: "Mirrors the EU declaration; original held on thermal paper.", lines: ["Content identical to the EU Declaration of Conformity, with UK designated standards.", "Original transmitted by Group 3 fax; thermal copy retained for 99 years (fades after 7)."] }
        : NA("Not electrical or electronic equipment."),
    },
    {
      code: "FCC", title: "FCC Part 15 SDoC & ICES-003",
      reg: "47 CFR Part 15 Subpart B · ICES-003 Issue 7",
      applies: (p) => p.kind === "active"
        ? { status: "Issued", pill: "pill-ok", why: `Class ${p.emc} digital device`, lines: [`Supplier's Declaration of Conformity: ${p.sku} complies with Part 15 of the FCC Rules, Class ${p.emc}.`, "Operation is subject to the following two conditions: (1) this device may not cause harmful interference, and (2) this device must accept any interference received, including interference from fax handshakes.", `CAN ICES-003(${p.emc}) / NMB-003(${p.emc})`, "Responsible party (US): API MYSTIFIER(TM) Federal Desk, GSA Schedule GS-35F-1999."] }
        : NA("Passive product, not a digital device."),
    },
    {
      code: "CB", title: "Product Safety CB Test Report",
      reg: "IEC 62368-1:2018 (audio/video, ICT) · IECEE CB Scheme",
      applies: (p) => hasMains(p)
        ? { status: "Issued", pill: "pill-ok", why: p.kind === "mains" ? "Cord set assessed as a component" : "Class I equipment", lines: [`Equipment under test: ${p.sku}`, `Classification: ${p.kind === "mains" ? "detachable cord set, rated 10 A 250 V" : "Class I, pluggable equipment type A, for use in restricted access locations"}`, `Hazards addressed: ${p.special}`, "Verdict: PASS. Test laboratory: Kouvola Mainframe Park Test House (in-house, Bunker 4B)."] }
        : NA("No mains connection; no electrical energy source above ES1."),
    },
    {
      code: "EMC", title: "EMC Test Report",
      reg: "EN 55032 emissions · EN 55035 immunity · EN 61000-3-2/-3",
      applies: (p) => p.kind === "active"
        ? { status: "Issued", pill: "pill-ok", why: `Class ${p.emc} emissions`, lines: [`Radiated and conducted emissions: Class ${p.emc}, PASS with 0.3 dB margin.`, "Immunity (ESD, EFT, surge, RF): performance criterion B. During surge tests the device returned HTTP/1.0 200 OK.", `Harmonics: ${p.power && p.power.max > 75 ? "Class A limits, PASS" : "below 75 W, no limits apply"}.`] }
        : NA("Passive product; EMC Directive does not apply to inherently benign equipment."),
    },
    {
      code: "ROHS", title: "RoHS Material Declaration (IPC-1752A Class D)",
      reg: "RoHS 2011/65/EU Annex II · (EU) 2015/863 · EN IEC 63000",
      applies: (p) => ({
        status: isEee(p) ? "Issued" : "Issued (voluntary)", pill: "pill-ok",
        why: p.exemptions.length ? `${p.exemptions.length} exemption${p.exemptions.length > 1 ? "s" : ""} used` : "No exemptions used",
        lines: [...substances(p).map((s) => `${s.name}: max ${s.value} ppm (limit ${s.limit} ppm)${s.exempt ? ` [exemption ${s.exempt}]` : ""}`), `Exemptions: ${p.exemptions.length ? p.exemptions.join("; ") : "none"}`],
      }),
    },
    {
      code: "REACH", title: "REACH Article 33 SVHC Statement",
      reg: "Regulation (EC) 1907/2006 · Candidate List (current edition)",
      applies: (p) => ({
        status: "Issued", pill: p.svhc.startsWith("None") ? "pill-ok" : "pill-warn", why: p.svhc,
        lines: [`Substances of very high concern above 0.1 % w/w in any article: ${p.svhc}.`, "SCIP database notification: submitted where required; the SCIP number has been faxed to ECHA."],
      }),
    },
    {
      code: "WEEE", title: "WEEE Registration & Take-Back",
      reg: "Directive 2012/19/EU · Finnish Waste Act 646/2011",
      applies: (p) => isEee(p)
        ? { status: "Registered", pill: "pill-ok", why: "Crossed-out wheelie bin marking applied", lines: ["Producer registration: Pirkanmaa ELY Centre producer register, ref. FI-WEEE-1999-0088.", "Take-back: return to the manufacturer by tape van, or post the device to Sub-Basement 4B with Form 88-W.", `Category: ${p.kind === "active" && p.weight > 25 ? "4 (large equipment)" : "5/6 (small equipment, small IT)"}`] }
        : NA("Not electrical or electronic equipment; dispose with ordinary waste or keep forever."),
    },
    {
      code: "BATT", title: "Battery Regulation Declaration",
      reg: "Regulation (EU) 2023/1542",
      applies: (p) => p.battery
        ? { status: "Issued", pill: "pill-ok", why: p.battery, lines: [`Battery: ${p.battery}.`, "Removal and replacement instructions are provided in Binder 4 and as a microfiche insert.", "Collection: separate collection symbol applied; batteries taken back free of charge."] }
        : NA("Product contains no battery."),
    },
    {
      code: "PACK", title: "Packaging & Packaging Waste Declaration",
      reg: "Regulation (EU) 2025/40 (PPWR) · Directive 94/62/EC",
      applies: (p) => ({ status: "Issued", pill: "pill-ok", why: p.packaging, lines: [`Packaging: ${p.packaging}.`, "Heavy metals in packaging (Pb+Cd+Hg+Cr VI): below 100 ppm.", "Packaging minimisation: under review by the CAB, which requested additional packaging for the review documents."] }),
    },
    {
      code: "CMRT", title: "Conflict Minerals Reporting Template",
      reg: "RMI CMRT 6.x · Regulation (EU) 2017/821 · Dodd-Frank s.1502",
      applies: (p) => ({
        status: "Issued", pill: "pill-ok", why: isEee(p) ? "3TG present; all smelters RMAP conformant" : "No 3TG present",
        lines: [isEee(p) ? "Tin, tantalum, tungsten and gold are present in solder, capacitors and gold-plated contacts. All 41 smelters in the supply chain are RMAP conformant." : "No tin, tantalum, tungsten or gold is intentionally added.", "Declaration scope: product level. Template faxed to customers on request."],
      }),
    },
    {
      code: "PCF", title: "Product Carbon Footprint",
      reg: "ISO 14067:2018 · cradle-to-grave, 5-year use phase",
      applies: (p) => {
        const use = p.power ? Math.round(((p.power.idle * 0.7 + p.power.max * 0.3) * 8760 * 5) / 1000 * 0.08) : 0;
        return {
          status: "Issued", pill: "pill-ok", why: `${fmt(p.pcf, p.pcf < 100 ? 2 : 0)} kg CO2e`,
          lines: [`Total: ${fmt(p.pcf, p.pcf < 100 ? 2 : 0)} kg CO2e per unit.`, p.power ? `Use phase assumes 5 years at 70 % idle / 30 % maximum load on the Finnish grid (80 g CO2e/kWh): approx. ${fmt(use)} kg CO2e of the total is operational.` : "No use-phase energy (passive product).", "Transport includes one tape van journey Kouvola-customer-Kouvola."],
        };
      },
    },
    {
      code: "ERP", title: "Ecodesign Information Requirements",
      reg: "Ecodesign Regulation (EU) 2024/1781 implementing measures",
      applies: (p) => p.ecodesign
        ? { status: p.ecodesign.status, pill: p.ecodesign.status === "Issued" ? "pill-ok" : "pill-warn", why: p.ecodesign.reg, lines: [`Implementing measure: ${p.ecodesign.reg}.`, `Power: off ${p.power.off} W, idle ${fmt(p.power.idle)} W, maximum ${fmt(p.power.max)} W.`, p.ecodesign.note] }
        : NA(p.power ? "No implementing measure covers this product type." : "Passive product."),
    },
    {
      code: "MTBF", title: "Reliability Prediction (MTBF)",
      reg: "Telcordia SR-332 Issue 4 · 40 C ambient",
      applies: (p) => p.mtbf
        ? { status: "Issued", pill: "pill-ok", why: p.sku === "TYPE-APL-1979" ? `${fmt(p.mtbf)} keystrokes per switch` : `${fmt(p.mtbf)} hours`, lines: [`Predicted MTBF: ${fmt(p.mtbf)} ${p.sku === "TYPE-APL-1979" ? "keystrokes per buckling spring" : "hours"} (parts-count method, Telcordia SR-332).`, "Field data: insufficient, because customers do not report failures that return HTTP 200 OK."] }
        : NA("Passive product; no reliability prediction applicable."),
    },
    {
      code: "SDS", title: "Safety Data Sheet",
      reg: "REACH Article 31 & Annex II · CLP (EC) 1272/2008",
      applies: (p) => p.sds
        ? { status: "Issued", pill: "pill-ok", why: p.sds, lines: [`Substance or mixture supplied with the product: ${p.sds}.`, "16 sections per REACH Annex II, in English and Finnish. Section 16 refers back to the CAB."] }
        : NA("Article without supplied substances or mixtures; no SDS required."),
    },
  ];

  // RoHS Annex II substances; measured maxima are fixed per SKU so every visit shows the same report.
  const RESTRICTED = [["Lead (Pb)", 1000], ["Mercury (Hg)", 1000], ["Cadmium (Cd)", 100], ["Hexavalent chromium (Cr VI)", 1000], ["Polybrominated biphenyls (PBB)", 1000], ["Polybrominated diphenyl ethers (PBDE)", 1000], ["DEHP", 1000], ["BBP", 1000], ["DBP", 1000], ["DIBP", 1000]];
  const seeded = (s) => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return () => ((h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0) / 4294967296); };
  function substances(p) {
    const rnd = seeded(p.sku);
    return RESTRICTED.map(([name, limit]) => {
      const leadExempt = name.startsWith("Lead") && p.exemptions.find((e) => /lead/i.test(e));
      const hgExempt = name.startsWith("Mercury") && p.exemptions.find((e) => /mercury/i.test(e));
      const exempt = leadExempt || hgExempt;
      const value = exempt ? Math.round(limit * (8 + rnd() * 70)) : Math.round(limit * rnd() * 0.12);
      return { name, limit, value, exempt: exempt ? (hgExempt ? "request 88-B (pending)" : exempt.split(" ")[0]) : null };
    });
  }

  let selected = PRODUCTS[0].sku;

  function renderPicker() {
    const groups = [...new Set(PRODUCTS.map((p) => p.group))];
    $("hwPicker").innerHTML = groups.map((g) => `
      <div class="cmp-picker-group"><span>${g}</span>${PRODUCTS.filter((p) => p.group === g).map((p) => `
        <button type="button" class="filter-btn${p.sku === selected ? " active" : ""}" data-sku="${p.sku}" aria-pressed="${p.sku === selected}">${p.sku}</button>`).join("")}
      </div>`).join("");
  }

  function docText(p, d, r) {
    const bar = "=".repeat(72);
    return [
      FICTION_NOTE, bar,
      `${d.title.toUpperCase()}`,
      `Document no. ${d.code}-${p.sku}-r3   Regulation: ${d.reg}`,
      `Product: ${p.name} (${p.sku})`,
      `Manufacturer: ${MANUFACTURER}`,
      `Status: ${r.status}`, bar,
      ...(r.lines || [r.why]),
      bar, "Controlled copy. Printed copies are uncontrolled unless faxed.", FICTION_NOTE,
    ].join("\r\n");
  }

  function renderProduct() {
    const p = PRODUCTS.find((x) => x.sku === selected);
    const results = DOCS.map((d) => ({ d, r: d.applies(p) }));
    const issued = results.filter(({ r }) => r.status !== "Not applicable").length;
    $("hwTitle").textContent = p.name.replace(/\(TM\)/g, "™");
    $("hwFacts").innerHTML = [
      ["Documents", `${issued} of ${DOCS.length} applicable`],
      ["Power (off / idle / max)", p.power ? `${p.power.off} / ${fmt(p.power.idle, p.power.idle < 10 ? 1 : 0)} / ${fmt(p.power.max, p.power.max < 10 ? 3 : 0)} W` : "Passive"],
      ["Noise (declared)", p.noise ? `${p.noise} dB(A)` : "Silent"],
      ["Mass", `${fmt(p.weight, p.weight < 10 ? 2 : 0)} kg`],
      ["Carbon footprint", `${fmt(p.pcf, p.pcf < 100 ? 2 : 0)} kg CO2e`],
      ["EMC class", p.emc ? `Class ${p.emc}` : "N/A"],
    ].map(([k, v]) => `<div class="cmp-kpi"><strong>${v}</strong><span>${k}</span></div>`).join("");
    $("hwSpecial").textContent = p.special;
    $("hwDocs").innerHTML = results.map(({ d, r }) => `
      <article class="cmp-doc${r.status === "Not applicable" ? " is-na" : ""}">
        <header><span class="cmp-doc-code">${d.code}-${p.sku}-r3</span><span class="pill ${r.pill}">${esc(r.status)}</span></header>
        <h3>${esc(d.title)}</h3>
        <p class="cmp-reg">${esc(d.reg)}</p>
        <p>${esc(r.why)}</p>
        ${r.status === "Not applicable" ? "" : `<button type="button" class="btn btn-secondary btn-sm" data-doc="${d.code}">Download .txt</button>`}
      </article>`).join("");
    $("hwRohs").innerHTML = substances(p).map((s) => `
      <tr><td>${s.name}</td><td>${fmt(s.limit)}</td><td>${fmt(s.value)}</td>
      <td>${s.exempt ? `<span class="pill pill-warn">Exemption ${esc(s.exempt)}</span>` : s.value <= s.limit ? `<span class="pill pill-ok">Below limit</span>` : `<span class="pill pill-err">Above limit</span>`}</td></tr>`).join("");
    $("hwExemptions").textContent = p.exemptions.length ? `Exemptions used: ${p.exemptions.join("; ")}.` : "No RoHS exemptions used.";
  }

  function downloadAll() {
    const p = PRODUCTS.find((x) => x.sku === selected);
    const parts = DOCS.map((d) => ({ d, r: d.applies(p) })).filter(({ r }) => r.status !== "Not applicable").map(({ d, r }) => docText(p, d, r));
    download(`${p.sku}-compliance-dossier.txt`, parts.join("\r\n\r\n\f\r\n"));
  }

  // ===========================================================================
  // Wiring
  // ===========================================================================
  document.addEventListener("click", (e) => {
    const theme = e.target.closest("[data-soa-theme]");
    if (theme) {
      soaTheme = theme.dataset.soaTheme;
      document.querySelectorAll("[data-soa-theme]").forEach((b) => { b.classList.toggle("active", b === theme); b.setAttribute("aria-pressed", b === theme); });
      return renderSoa();
    }
    const sku = e.target.closest("[data-sku]");
    if (sku && sku.closest("#hwPicker")) {
      selected = sku.dataset.sku;
      history.replaceState(null, "", `#${selected}`);
      renderPicker();
      return renderProduct();
    }
    const doc = e.target.closest("[data-doc]");
    if (doc) {
      const p = PRODUCTS.find((x) => x.sku === selected);
      const d = DOCS.find((x) => x.code === doc.dataset.doc);
      return download(`${d.code}-${p.sku}-r3.txt`, docText(p, d, d.applies(p)));
    }
  });
  $("soaStatus").addEventListener("change", (e) => { soaStatus = e.target.value; renderSoa(); });
  $("soaSearch").addEventListener("input", (e) => { soaQuery = e.target.value; renderSoa(); });
  $("soaCsv").addEventListener("click", soaCsv);
  $("hwAll").addEventListener("click", downloadAll);

  const fromHash = decodeURIComponent(location.hash.slice(1));
  if (PRODUCTS.some((p) => p.sku === fromHash)) {
    selected = fromHash;
    requestAnimationFrame(() => document.getElementById("hardware")?.scrollIntoView());
  }
  renderSoaSummary();
  renderSoa();
  renderPicker();
  renderProduct();
})();

// Investor Relations: deterministic share-price chart and downloadable reports (all fictional).
(() => {
  "use strict";

  const NS = "http://www.w3.org/2000/svg";
  const el = (name, attrs) => {
    const node = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    return node;
  };

  // --- Share price chart: 365 days at €19.98–€19.99, Fridays halted -------------
  const chart = document.getElementById("irChart");
  if (chart) {
    const W = 640, H = 240, L = 56, R = 12, T = 14, B = 30;
    const lo = 19.975, hi = 19.995;
    const x = (i) => L + (i / 364) * (W - L - R);
    const y = (p) => T + ((hi - p) / (hi - lo)) * (H - T - B);
    let seed = 1999;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
    const prices = [];
    let p = 19.99;
    for (let i = 0; i < 365; i++) {
      if (i % 7 !== 4) p = rnd() < 0.08 ? 19.98 : 19.99; // the CAB keeps volatility in check
      prices.push(p);
    }
    const frag = document.createDocumentFragment();
    for (let i = 4; i < 365; i += 7) {
      frag.append(el("rect", { class: "halt", x: x(i) - 0.8, y: T, width: Math.max(1.6, (W - L - R) / 364), height: H - T - B }));
    }
    for (const g of [19.98, 19.985, 19.99]) {
      frag.append(el("line", { class: "grid", x1: L, x2: W - R, y1: y(g), y2: y(g) }));
      const label = el("text", { x: L - 6, y: y(g) + 4, "text-anchor": "end" });
      label.textContent = `€${g.toFixed(3)}`;
      frag.append(label);
    }
    const pts = prices.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
    frag.append(el("path", { class: "area", d: `M${x(0)},${H - B} L${pts.join(" L")} L${x(364)},${H - B} Z` }));
    frag.append(el("path", { class: "line", d: `M${pts.join(" L")}` }));
    ["Dec", "Mar", "Jun", "Sep", "Nov"].forEach((m, k) => {
      const t = el("text", { x: x(Math.round(k * 91)), y: H - 10, "text-anchor": k === 0 ? "start" : k === 4 ? "end" : "middle" });
      t.textContent = m;
      frag.append(t);
    });
    chart.append(frag);
  }

  // --- Downloadable reports ------------------------------------------------------
  const NOTE = "FICTIONAL DOCUMENT. API MYSTIFIER(TM) Oy is a fictional company on a satire website. Nothing in this document is an offer of securities or investment advice.";
  const bar = "=".repeat(72);
  const DOCS = {
    annual: ["IR-1999-MYST-AR2026.txt", [
      "API MYSTIFIER(TM) Oy  ANNUAL REPORT FY2026",
      bar,
      "1. CEO's review",
      "   FY2026 was the year the industry tried to make integration easy. We did not.",
      "2. Key figures",
      "   Revenue                               EUR 14.2 million   (+19.99 %)",
      "   Professional services share           87 %",
      "   Average partner onboarding            14 weeks           (+2 weeks)",
      "   Pages faxed by customers              1.9 million",
      "   Responses returned as HTTP 200 OK     100.00 %",
      "   Error messages customers could read   0",
      "3. Outlook FY2027",
      "   Revenue is expected to grow, provided nothing becomes simpler.",
      "4. Proposed dividend",
      "   EUR 0.1999 per share, paid in 1600 BPI 9-track tape reels on 31.03.2027.",
      "5. Auditor's report",
      "   The Audit & Microfiche Committee reconciled the ledger against the tape copy by eye.",
    ]],
    governance: ["IR-1999-MYST-CGS2026.txt", [
      "API MYSTIFIER(TM) Oy  CORPORATE GOVERNANCE STATEMENT FY2026",
      bar,
      "Board of Directors: 7 members, 5 independent. Chair: Margit Halonen-Bergstrom.",
      "Committees: Audit & Microfiche; Remuneration; Nomination & Succession; Legacy Preservation.",
      "Change Advisory Board: sits above the CEO, meets Thursdays, ratifies committee decisions.",
      "Reporting lines: certified acyclic by the Change Advisory Board on 31.12.1999.",
      "Related-party transactions: one non-executive director also invoices the company as a",
      "Certified Executive Trainer; reviewed annually by a committee he mostly does not sit on.",
    ]],
    remuneration: ["IR-1999-MYST-REM2026.txt", [
      "API MYSTIFIER(TM) Oy  REMUNERATION REPORT FY2026",
      bar,
      "Board fees: paid quarterly by cheque, posted second class.",
      "CEO: fixed salary plus a long-term incentive that vests only when a partner integration",
      "     exceeds fourteen weeks. FY2026 vesting: 100 %.",
      "Executive bonuses: paid in 9-track tape reels at market value.",
      "Pension: defined benefit, administered by the Kouvola Mainframe Pension Fund.",
    ]],
  };
  document.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-ir-doc]");
    if (!btn) return;
    const [filename, lines] = DOCS[btn.dataset.irDoc];
    const text = [NOTE, bar, ...lines, bar, NOTE].join("\r\n");
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  });
})();

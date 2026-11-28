(() => {
  const RECIPIENT = "kyosti.herrala@gmail.com";

  // 1. 90-Day "100.00% HTTP 200 OK" Uptime Telemetry Board
  const SERVICES = [
    { name: "GatewayServlet.asmx Core Proxy", note: "12-NS SOAP + Inverted GET-Writes", faults: 14820 },
    { name: "Ring-LWE Post-Quantum TLS Edge (q=3329)", note: "Hybrid X25519MLKEM768 + E-2501 Panic", faults: 4912 },
    { name: "9×9 Sudoku Proof-of-Humanity Gate", note: "Piped MRV Verifier (E-6502/E-6503)", faults: 9304 },
    { name: "4-Phase Session & Random Eviction Broker", note: "Rolling Step Tokens + 25% Eviction", faults: 6188 },
    { name: "TraceOracle.asmx & 9-Track Tape Robot", note: "3-Lookup Volatile Buffer → 1600 BPI Reel", faults: 3841 },
    { name: "Native Rust APL Middleware Engine", note: "Right-to-Left ⎕TAG / ⎕REJECT Evaluator", faults: 2107 },
    { name: "JSN-99 Strict RFC-8259 Rejector", note: "100% Standard JSON Rejection (E-4001)", faults: 19450 },
    { name: "Form 88-B Procurement & Fax Relay", note: "Serverless Order Dispatch → Gmail", faults: 0 },
  ];

  const uptimeBoard = document.getElementById("uptimeBoard");
  if (uptimeBoard) {
    uptimeBoard.innerHTML = SERVICES.map((svc, idx) => {
      const bars = Array.from({ length: 30 }, (_, d) => {
        const dayFaults = svc.faults > 0 ? Math.floor((svc.faults / 30) * (0.7 + ((idx * 7 + d * 13) % 7) * 0.1)) : 0;
        const tip = dayFaults > 0
          ? `Day -${30 - d}: 100.00% HTTP 200 OK (${dayFaults.toLocaleString("en-US")} fatal rejections served cleanly as 200 OK)`
          : `Day -${30 - d}: 100.00% HTTP 200 OK (Zero client faults)`;
        return `<span class="uptime-seg" title="${tip}" aria-label="${tip}"></span>`;
      }).join("");
      return `
        <div class="uptime-row">
          <div class="uptime-meta">
            <div>
              <strong>${svc.name}</strong>
              <span class="uptime-sub">${svc.note}</span>
            </div>
            <span class="badge-pass">100.00% HTTP 200 OK</span>
          </div>
          <div class="uptime-bars" role="img" aria-label="30-period 100 percent HTTP 200 OK telemetry for ${svc.name}">
            ${bars}
          </div>
        </div>
      `;
    }).join("");
  }

  // 2. Searchable Security Controls Inventory
  const CONTROLS = [
    ["SEC-001", "crypto", "Zero-Failure Ring-LWE Lattice KEM (q=3329, n=256) + SHA-256-CTR + HMAC-SHA256 native TLS tunnel", "IMPLEMENTED IN RUST"],
    ["SEC-002", "crypto", "Edge Hybrid X25519MLKEM768 policy rejecting pre-quantum classical X25519 handshakes with E-2501", "ENFORCED LIVE"],
    ["SEC-003", "crypto", "Constant-time byte comparison on HMAC-SHA1 / HMAC-SHA256 / HMAC-MD4 / Split-Header MAC verification", "IMPLEMENTED IN RUST"],
    ["SEC-004", "crypto", "Multi-Century Cryptographic Diversity: authentic 1989 RFC 1319 MD2 Pi S-box + 1990 RFC 1320 MD4 inside PQ-TLS", "VERIFIED (W-250)"],
    ["SEC-005", "runtime", "Zero external Cargo dependencies (pure Rust std) and zero external npm runtime dependencies (zero supply-chain CVEs)", "0 DEPENDENCIES"],
    ["SEC-006", "runtime", "XXE-safe internal DTD ritual parser: allows <!ENTITY corp \"CORP-1999\"> while strictly blocking external SYSTEM/PUBLIC entities", "VERIFIED SAFE"],
    ["SEC-007", "runtime", "Mandatory single-use client-bound 9×9 Sudoku Proof-of-Humanity gate with Fibonacci escalating lockouts", "ENFORCED LIVE"],
    ["SEC-008", "runtime", "4-Phase stateful session handshake with rolling X-Session-Step-Token and spontaneous mid-flight lease eviction", "ENFORCED LIVE"],
    ["SEC-009", "runtime", "Sandboxed pure-Rust APL request middleware interpreter (bounded iota vector allocation, zero shell/FS access)", "SANDBOXED"],
    ["SEC-010", "governance", "Opaque primary error channels (HTTP/1.0 200 OK + X-Trace-Id) preventing reconnaissance leakage on primary channel", "ENFORCED LIVE"],
    ["SEC-011", "governance", "Automatic volatile trace purge after Lookup #3 onto write-only 1600 BPI 9-track magnetic tape (E-9001)", "ACTIVE"],
    ["SEC-012", "governance", "Physical brass Cruelty Level 5 keylock & 15 mK dilution cryostat perimeter in Sub-Basement 4B, Kouvola", "CAB CERTIFIED"],
  ];

  let activeCtrlCat = "all";
  const controlsBody = document.getElementById("controlsTableBody");
  const controlSearch = document.getElementById("controlSearch");

  function renderControls(query = "") {
    if (!controlsBody) return;
    const q = query.trim().toLowerCase();
    const rows = CONTROLS.filter(([id, cat, spec, status]) => {
      const catOk = activeCtrlCat === "all" || cat === activeCtrlCat;
      const qOk = !q || `${id} ${cat} ${spec} ${status}`.toLowerCase().includes(q);
      return catOk && qOk;
    });
    if (rows.length === 0) {
      controlsBody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--ink-muted);padding:24px">No security controls matched your filter.</td></tr>`;
      return;
    }
    const labels = { crypto: "Cryptography", runtime: "Rust Runtime & Auth", governance: "Tape & Bunker Governance" };
    controlsBody.innerHTML = rows
      .map(
        ([id, cat, spec, status]) => `
        <tr>
          <td><code>${id}</code></td>
          <td><strong>${labels[cat] || cat}</strong></td>
          <td>${spec}</td>
          <td><span class="badge-pass">${status}</span></td>
        </tr>`
      )
      .join("");
  }

  document.querySelectorAll("[data-ctrl-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-ctrl-cat]").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      activeCtrlCat = btn.dataset.ctrlCat;
      renderControls(controlSearch ? controlSearch.value : "");
    });
  });

  if (controlSearch) {
    controlSearch.addEventListener("input", (e) => renderControls(e.target.value));
  }
  renderControls();

  // 3. NDA-Gated Compliance Artifact Request Form
  const auditForm = document.getElementById("trustAuditForm");
  const auditReceipt = document.getElementById("auditReceipt");
  const auditBtn = document.getElementById("btnSubmitAudit");

  if (auditForm && auditReceipt) {
    auditForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = document.getElementById("audName").value.trim();
      const email = document.getElementById("audEmail").value.trim();
      const company = document.getElementById("audCompany").value.trim();
      const artifact = document.getElementById("audArtifact").value;
      const notes = document.getElementById("audNotes").value.trim();

      const origText = auditBtn.textContent;
      auditBtn.disabled = true;
      auditBtn.textContent = "Logging Audit Request...";

      try {
        const fd = new URLSearchParams();
        fd.set("form-name", "trust-audit-request-1999");
        fd.set("recipient-email", RECIPIENT);
        fd.set("name", name);
        fd.set("email", email);
        fd.set("company", company);
        fd.set("artifact", artifact);
        fd.set("notes", notes);
        await fetch("/", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: fd.toString(),
        });
      } catch {
        // Non-blocking fallback when running locally without Netlify Forms
      }

      const audId = `AUD-1999-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      const subj = `[API Mystifier Trust Center ${audId}] ${artifact} (${company})`;
      const body = [
        `API MYSTIFIER™ TRUST CENTER AUDIT REQUEST`,
        `Audit Trace ID : ${audId}`,
        `Requester      : ${name} <${email}>`,
        `Organization   : ${company}`,
        `Artifact       : ${artifact}`,
        `Notes / Fax    : ${notes || "(none)"}`,
      ].join("\n");
      const mailtoUrl = `mailto:${encodeURIComponent(RECIPIENT)}?subject=${encodeURIComponent(subj)}&body=${encodeURIComponent(body)}`;

      auditReceipt.style.display = "block";
      auditReceipt.innerHTML = `
        <div><strong>AUDIT PACKAGE REQUEST LOGGED (HTTP/1.0 200 OK)</strong></div>
        <div>Audit Trace ID: <strong>${audId}</strong> · Artifact: <strong>${artifact}</strong></div>
        <div style="margin-top:6px;color:var(--ink-body)">Queued for Assurance Desk review at <strong>${RECIPIENT}</strong> (estimated Group 3 Fax delivery: 3–5 business quarters).</div>
        <div class="order-receipt-actions">
          <a class="btn btn-primary btn-sm" href="${mailtoUrl}">Open Pre-Filled Email to ${RECIPIENT}</a>
        </div>
      `;
      auditForm.reset();
      auditBtn.disabled = false;
      auditBtn.textContent = origText;
    });
  }

  const crtBtn = document.getElementById("btnToggleCrt");
  if (crtBtn) {
    crtBtn.addEventListener("click", () => {
      document.body.classList.toggle("high-contrast-print");
    });
  }
})();

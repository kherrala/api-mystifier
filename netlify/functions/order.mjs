// ============================================================================
// API MYSTIFIER™ — Hardware Order Form 88-B Serverless Handler (Netlify v2)
// ============================================================================
// Bound to POST /submit-order (and /.netlify/functions/order).
// Validates hardware appliance orders, calculates authoritative totals, and
// dispatches formatted order emails to kyosti.herrala@gmail.com via:
//   1. Resend API (when RESEND_API_KEY env var is configured in Netlify)
//   2. SendGrid API (when SENDGRID_API_KEY env var is configured in Netlify)
//   3. Generic JSON webhook (when ORDER_WEBHOOK_URL env var is configured)
// Also pairs with Netlify Forms (data-netlify="true") on /marketplace.html and
// returns a pre-filled mailto: link as an instant zero-config fallback.

import crypto from "node:crypto";

export const config = {
  path: "/submit-order",
};

export const ORDER_RECIPIENT = "kyosti.herrala@gmail.com";
export const FAX_HANDLING_FEE = 499;

export const HARDWARE_CATALOG = {
  "ESB-9000-4U": {
    sku: "ESB-9000-4U",
    category: "hardware",
    name: "MYSTIFIER-9000™ 4U Rackmount XML Appliance",
    price: 49999,
  },
  "Q-TAPE-3329": {
    sku: "Q-TAPE-3329",
    category: "hardware",
    name: "Q-TAPE-3329™ Cryo Ring-LWE & 9-Track Archiver",
    price: 189000,
  },
  "TYPE-APL-1979": {
    sku: "TYPE-APL-1979",
    category: "hardware",
    name: "TYPE-APL-1979™ Mechanical Middleware Keyboard",
    price: 1979,
  },
  "SUDOKU-HSM-81": {
    sku: "SUDOKU-HSM-81",
    category: "hardware",
    name: "SUDOKU-HSM-81™ Proof-of-Humanity Accelerator",
    price: 24500,
  },
  "CP037-DB25": {
    sku: "CP037-DB25",
    category: "hardware",
    name: "EBCDIC-037-PRO™ Parallel-Port BOM Injector",
    price: 899,
  },
  "IDOC-PRT-1063": {
    sku: "IDOC-PRT-1063",
    category: "hardware",
    name: "SAP-IDOC-1063™ Tractor-Feed Greenbar Line Printer",
    price: 14800,
  },
  "FAX-SOC2-G3": {
    sku: "FAX-SOC2-G3",
    category: "hardware",
    name: "FAX-GATEWAY-G3™ Group 3 Compliance Transceiver",
    price: 6400,
  },
  "OWL-REAS-2U": {
    sku: "OWL-REAS-2U",
    category: "hardware",
    name: "ONTOLOGY-2U™ W3C Web 3.0 OWL 2 Tableaux Reasoner",
    price: 38500,
  },
  "TAPE-REEL-1600": {
    sku: "TAPE-REEL-1600",
    category: "hardware",
    name: "Certified 1600 BPI 9-Track Magnetic Tape Vault (10-Pack)",
    price: 1199,
  },
  "CERT-SOA-99": {
    sku: "CERT-SOA-99",
    category: "certification",
    name: "Certified Principal Legacy Friction Architect (CPLFA-1999™)",
    price: 4995,
  },
  "CERT-OWL-SAP": {
    sku: "CERT-OWL-SAP",
    category: "certification",
    name: "Certified W3C Web 3.0 OWL 2 & SAP IDoc Bridge Master",
    price: 3850,
  },
  "CERT-APL-2741": {
    sku: "CERT-APL-2741",
    category: "certification",
    name: "Certified IBM 2741 APL Middleware Grandmaster (Level 5)",
    price: 2950,
  },
  "DOC-BIND-640": {
    sku: "DOC-BIND-640",
    category: "documentation",
    name: "1999 API Specification Compendium (6-Volume 3-Ring Binder Set)",
    price: 2499,
  },
  "DOC-SAP-WE60": {
    sku: "DOC-SAP-WE60",
    category: "documentation",
    name: "SAP R/3 4.6C WE60 IDoc Copybook & BAPI Field Dictionary",
    price: 1299,
  },
  "DOC-FICHE-99": {
    sku: "DOC-FICHE-99",
    category: "documentation",
    name: "Complete Error Catalog & OWL 2 Ontology Microfiche Vault Kit",
    price: 1850,
  },
  // Audiophile Interconnects & Mains Conditioning (hi-fi enthusiast SKUs)
  "HIFI-HDMI-8K": {
    sku: "HIFI-HDMI-8K",
    category: "audiophile",
    name: "PURE-OHM 8K™ Directional Audiophile HDMI Interconnect (1.5 m)",
    price: 2499,
  },
  "HIFI-HDMI-XML": {
    sku: "HIFI-HDMI-XML",
    category: "audiophile",
    name: "HDMI-XML 1999™ Schema-Validated Reference HDMI Cable (3 m)",
    price: 7999,
  },
  "HIFI-PWR-SOV": {
    sku: "HIFI-PWR-SOV",
    category: "audiophile",
    name: "MAINS-SOVEREIGN™ Cryo-Treated Audiophile Power Cable (2 m)",
    price: 6800,
  },
  "HIFI-LIFT-4": {
    sku: "HIFI-LIFT-4",
    category: "audiophile",
    name: "LEVITAS™ Ceramic Cable Elevators (Set of 4)",
    price: 1299,
  },
  // Apple-Style Configure-To-Order (CTO) System & MystifierCare+™ Support SKUs
  "CTO-CRYPTO-TRIPLE": {
    sku: "CTO-CRYPTO-TRIPLE",
    category: "config-upgrade",
    name: "CTO Upgrade: Triple-Antique MD2+MD4+MD5 + SHA-1 ASIC",
    price: 8500,
  },
  "CTO-CRYPTO-RLWE": {
    sku: "CTO-CRYPTO-RLWE",
    category: "config-upgrade",
    name: "CTO Upgrade: Ring-LWE q=3329 Lattice + 1989 MD2 Dual-Century Module",
    price: 24000,
  },
  "CTO-ROM-EBCDIC": {
    sku: "CTO-ROM-EBCDIC",
    category: "config-upgrade",
    name: "CTO Upgrade: IBM EBCDIC-037 + RFC 2152 UTF-7 Character ROM",
    price: 4200,
  },
  "CTO-ROM-ESOTERIC": {
    sku: "CTO-ROM-ESOTERIC",
    category: "config-upgrade",
    name: "CTO Upgrade: Full Esoteric ROM (EDIFACT + HL7 v2.3 + ISO 8583 + W3C OWL 2 + SAP IDoc)",
    price: 16999,
  },
  "CTO-SILICON-SUDOKU": {
    sku: "CTO-SILICON-SUDOKU",
    category: "config-upgrade",
    name: "CTO Upgrade: 44-Blank Despair Sudoku HSM Board (240k grids/sec)",
    price: 12500,
  },
  "CTO-SILICON-APL": {
    sku: "CTO-SILICON-APL",
    category: "config-upgrade",
    name: "CTO Upgrade: Native IBM 2741 APL Co-Processor + TYPE-APL-1979™",
    price: 6800,
  },
  "CTO-ARCH-TAPE": {
    sku: "CTO-ARCH-TAPE",
    category: "config-upgrade",
    name: "CTO Upgrade: Twin-Reel 1600 BPI 9-Track Magnetic Tape Archival Drive",
    price: 19500,
  },
  "CTO-ARCH-COURIER": {
    sku: "CTO-ARCH-COURIER",
    category: "config-upgrade",
    name: "CTO Upgrade: Kouvola Sub-Basement Armored Tape Courier SLA (Annual)",
    price: 42000,
  },
  "CARE-GOLD-3YR": {
    sku: "CARE-GOLD-3YR",
    category: "support",
    name: "MystifierCare+™ Gold (3-Year Tape Replenishment & Group 3 Fax Support)",
    price: 18000,
  },
  "CARE-PLATINUM-247": {
    sku: "CARE-PLATINUM-247",
    category: "support",
    name: "MystifierCare+™ Platinum (24/7 On-Site SOA Chaplain & Quarterly CAB Retainer)",
    price: 65000,
  },
  "CARE-SOVEREIGN-4B": {
    sku: "CARE-SOVEREIGN-4B",
    category: "support",
    name: "MystifierCare+™ Sovereign Bunker SLA (Dedicated Kouvola Cage + 3:14 AM Crisis Memos)",
    price: 149000,
  },
  // Certified Executive Trainers & Sleazy Advisory Retainers
  "TRN-CHAD-VANCE": {
    sku: "TRN-CHAD-VANCE",
    category: "trainer",
    name: "Executive Retainer: Chadwick 'The Retainer' Vance III (1-Day Alignment Immersion)",
    price: 24500,
  },
  "TRN-GUNTHER-ESB": {
    sku: "TRN-GUNTHER-ESB",
    category: "trainer",
    name: "Executive Retainer: Dr. Günther Von Synergien (1-Day EBCDIC & XML Chaplaincy)",
    price: 19999,
  },
  "TRN-VERONICA-SDK": {
    sku: "TRN-VERONICA-SDK",
    category: "trainer",
    name: "Executive Retainer: Veronica 'Zero-PDF' Sterling (1-Day Procurement & Sudoku Lab)",
    price: 16800,
  },
  "TRN-WOLFGANG-SAP": {
    sku: "TRN-WOLFGANG-SAP",
    category: "trainer",
    name: "Executive Retainer: Herr Wolfgang 'MANDT 800' Transaktion (1-Day SAP IDoc Extraction)",
    price: 22400,
  },
  "TRN-THEODORA-OWL": {
    sku: "TRN-THEODORA-OWL",
    category: "trainer",
    name: "Executive Retainer: Prof. Theodora 'True Web 3.0' Ontology (1-Day OWL 2 Seminar)",
    price: 18900,
  },
  "TRN-REX-APL": {
    sku: "TRN-REX-APL",
    category: "trainer",
    name: "Executive Retainer: Rex 'Glyph-God' Iverson-Kowalski (1-Day Unreadable APL Clinic)",
    price: 15500,
  },
  // Yearly Re-Certification Program & EU 214-Page DPIA Binder SKUs
  "RECERT-ANNUAL-1": {
    sku: "RECERT-ANNUAL-1",
    category: "certification",
    name: "Yearly Re-Certification: CPLFA-1999™ / CAMA™ Annual Renewal (48 CBUs)",
    price: 1999,
  },
  "RECERT-SAP-OWL": {
    sku: "RECERT-SAP-OWL",
    category: "certification",
    name: "Yearly Re-Certification: W3C Web 3.0 OWL 2 & SAP IDoc Annual Audit",
    price: 2450,
  },
  "RECERT-CORP-50": {
    sku: "RECERT-CORP-50",
    category: "certification",
    name: "Enterprise Team Yearly Re-Certification Shield (Up to 50 Architects)",
    price: 68000,
  },
  "DOC-DPIA-214": {
    sku: "DOC-DPIA-214",
    category: "documentation",
    name: "Bound 214-Page EU GDPR Art. 35 DPIA & Schrems II Compliance Binder (3.2 kg)",
    price: 3400,
  },
};

export const PROMO_CODES = {
  BLACKFRIDAY1999: {
    code: "BLACKFRIDAY1999",
    label: "Black Friday Cyber Mainframe Rebate (Includes Complimentary Y2K Foil Sticker)",
    discountFor: (subtotal) => (subtotal >= 10000 ? 1999 : Math.min(subtotal, 199)),
  },
  CYBERMAINFRAME: {
    code: "CYBERMAINFRAME",
    label: "Cyber Mainframe Extended CAB Rebate",
    discountFor: (subtotal) => (subtotal >= 10000 ? 1999 : Math.min(subtotal, 199)),
  },
  CYBERMONDAY1999: {
    code: "CYBERMONDAY1999",
    label: "Cyber Monday Mainframe Rebate (Includes Complimentary Sputnik-1 20.005 MHz Sticker)",
    discountFor: (subtotal) => (subtotal >= 10000 ? 2000 : Math.min(subtotal, 200)),
  },
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Powered-By": "API-Mystifier-Procurement-ESB/1.999.0",
      "Cache-Control": "no-store",
    },
  });
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sanitizeText(val, maxLen = 500) {
  return String(val ?? "").trim().slice(0, maxLen);
}

function normalizeItems(rawItems) {
  if (!Array.isArray(rawItems)) return [];
  const merged = new Map();
  for (const item of rawItems) {
    if (!item || typeof item !== "object") continue;
    const sku = sanitizeText(item.sku, 40).toUpperCase();
    const qty = Math.min(99, Math.max(1, Math.floor(Number(item.qty ?? 1) || 1)));
    const catalogItem = HARDWARE_CATALOG[sku];
    if (!catalogItem) continue;
    const prev = merged.get(sku);
    if (prev) {
      prev.qty = Math.min(99, prev.qty + qty);
      prev.lineTotal = prev.qty * prev.price;
    } else {
      merged.set(sku, {
        sku: catalogItem.sku,
        name: catalogItem.name,
        price: catalogItem.price,
        qty,
        lineTotal: catalogItem.price * qty,
      });
    }
  }
  return [...merged.values()];
}

export function buildOrderEmailContent(order) {
  const itemLines = order.items
    .map(
      (i) =>
        `  - ${i.qty}x [${i.sku}] ${i.name} @ $${i.price.toLocaleString("en-US")} = $${i.lineTotal.toLocaleString("en-US")}`
    )
    .join("\n");

  const subject = `[API Mystifier Order ${order.orderId}] ${order.itemCount} appliance(s) — $${order.total.toLocaleString("en-US")} (${order.company || order.name})`;

  const text = [
    `API MYSTIFIER™ — FORM 88-B HARDWARE APPLIANCE ORDER`,
    `====================================================`,
    `Order Trace ID : ${order.orderId}`,
    `Submitted At   : ${order.submittedAt}`,
    `Recipient      : ${order.recipient}`,
    ``,
    `CUSTOMER DETAILS`,
    `  Name          : ${order.name}`,
    `  Email         : ${order.email}`,
    `  Company       : ${order.company || "(Not provided)"}`,
    `  PO / Cost Ctr : ${order.poNumber || "(None)"} / ${order.costCenter || "(None)"}`,
    `  Fax Number    : ${order.fax || "(Not provided)"}`,
    `  Cruelty Level : Level ${order.crueltyLevel}`,
    `  Ship-To Rack  : ${order.shippingAddress}`,
    ``,
    `ORDERED APPLIANCES`,
    itemLines,
    ``,
    `PRICING SUMMARY`,
    `  Catalog Subtotal          : $${order.subtotal.toLocaleString("en-US")}`,
    ...(order.discount > 0
      ? [`  Black Friday Promo (${order.promoCode}) : -$${order.discount.toLocaleString("en-US")}`]
      : []),
    `  Form 88-B Fax & Van Fee   : $${order.faxFee.toLocaleString("en-US")}`,
    `  GRAND TOTAL               : $${order.total.toLocaleString("en-US")}`,
    ``,
    `SPECIAL NOTES`,
    `  ${order.notes || "(None)"}`,
  ].join("\n");

  const rowsHtml = order.items
    .map(
      (i) =>
        `<tr>
          <td style="padding:8px;border:1px solid #ddd;font-family:monospace">${escapeHtml(i.sku)}</td>
          <td style="padding:8px;border:1px solid #ddd">${escapeHtml(i.name)}</td>
          <td style="padding:8px;border:1px solid #ddd;text-align:center">${i.qty}</td>
          <td style="padding:8px;border:1px solid #ddd;text-align:right">$${i.lineTotal.toLocaleString("en-US")}</td>
        </tr>`
    )
    .join("");

  const html = `
    <div style="font-family:system-ui,-apple-system,sans-serif;max-width:680px;color:#111">
      <h2 style="margin:0 0 8px">API MYSTIFIER™ — Form 88-B Hardware Order</h2>
      <p style="margin:0 0 16px;color:#555">Order Trace ID: <strong>${escapeHtml(order.orderId)}</strong> · Submitted: ${escapeHtml(order.submittedAt)}</p>
      <table style="border-collapse:collapse;width:100%;margin-bottom:16px">
        <tr><td style="padding:4px 8px"><strong>Name:</strong></td><td style="padding:4px 8px">${escapeHtml(order.name)}</td></tr>
        <tr><td style="padding:4px 8px"><strong>Email:</strong></td><td style="padding:4px 8px">${escapeHtml(order.email)}</td></tr>
        <tr><td style="padding:4px 8px"><strong>Company:</strong></td><td style="padding:4px 8px">${escapeHtml(order.company || "—")}</td></tr>
        <tr><td style="padding:4px 8px"><strong>PO / Cost Center:</strong></td><td style="padding:4px 8px">${escapeHtml(order.poNumber || "—")} / ${escapeHtml(order.costCenter || "—")}</td></tr>
        <tr><td style="padding:4px 8px"><strong>Fax:</strong></td><td style="padding:4px 8px">${escapeHtml(order.fax || "—")}</td></tr>
        <tr><td style="padding:4px 8px"><strong>Cruelty Preset:</strong></td><td style="padding:4px 8px">Level ${escapeHtml(order.crueltyLevel)}</td></tr>
        <tr><td style="padding:4px 8px"><strong>Shipping Address:</strong></td><td style="padding:4px 8px">${escapeHtml(order.shippingAddress)}</td></tr>
      </table>
      <table style="border-collapse:collapse;width:100%;margin-bottom:16px">
        <thead>
          <tr style="background:#f4f4f4">
            <th style="padding:8px;border:1px solid #ddd;text-align:left">SKU</th>
            <th style="padding:8px;border:1px solid #ddd;text-align:left">Appliance</th>
            <th style="padding:8px;border:1px solid #ddd">Qty</th>
            <th style="padding:8px;border:1px solid #ddd;text-align:right">Total</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <p><strong>Subtotal:</strong> $${order.subtotal.toLocaleString("en-US")}<br/>
         <strong>Form 88-B Fax &amp; Tape Van Fee:</strong> $${order.faxFee.toLocaleString("en-US")}<br/>
         <strong>Grand Total:</strong> $${order.total.toLocaleString("en-US")}</p>
      ${order.notes ? `<p><strong>Notes:</strong><br/>${escapeHtml(order.notes).replace(/\n/g, "<br/>")}</p>` : ""}
    </div>
  `.trim();

  const mailtoUrl = `mailto:${encodeURIComponent(order.recipient)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(text)}`;

  return { subject, text, html, mailtoUrl };
}

async function dispatchEmail(order, emailContent) {
  const env = typeof process !== "undefined" && process.env ? process.env : {};

  if (env.RESEND_API_KEY) {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: env.ORDER_FROM_EMAIL || "API Mystifier Orders <onboarding@resend.dev>",
        to: [order.recipient],
        reply_to: order.email,
        subject: emailContent.subject,
        text: emailContent.text,
        html: emailContent.html,
      }),
    });
    if (!resp.ok) {
      const errBody = await resp.text().catch(() => "");
      return {
        emailDispatched: false,
        provider: "resend",
        error: `Resend HTTP ${resp.status}: ${errBody.slice(0, 200)}`,
      };
    }
    return { emailDispatched: true, provider: "resend" };
  }

  if (env.SENDGRID_API_KEY) {
    const resp = await fetch("https://api.sendgrid.com/v3/mail/send", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.SENDGRID_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        personalizations: [{ to: [{ email: order.recipient }] }],
        from: { email: env.ORDER_FROM_EMAIL || order.recipient, name: "API Mystifier Orders" },
        reply_to: { email: order.email, name: order.name },
        subject: emailContent.subject,
        content: [
          { type: "text/plain", value: emailContent.text },
          { type: "text/html", value: emailContent.html },
        ],
      }),
    });
    if (!resp.ok) {
      const errBody = await resp.text().catch(() => "");
      return {
        emailDispatched: false,
        provider: "sendgrid",
        error: `SendGrid HTTP ${resp.status}: ${errBody.slice(0, 200)}`,
      };
    }
    return { emailDispatched: true, provider: "sendgrid" };
  }

  if (env.ORDER_WEBHOOK_URL) {
    const resp = await fetch(env.ORDER_WEBHOOK_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ order, subject: emailContent.subject, text: emailContent.text }),
    });
    return {
      emailDispatched: resp.ok,
      provider: "webhook",
      ...(resp.ok ? {} : { error: `Webhook HTTP ${resp.status}` }),
    };
  }

  return { emailDispatched: false, provider: "netlify-forms-only" };
}

export default async function handler(req) {
  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
      },
    });
  }

  if (req.method !== "POST") {
    return jsonResponse(
      {
        ok: false,
        error: "METHOD_NOT_ALLOWED",
        message: "Submit hardware appliance orders using POST /submit-order with JSON payload.",
        recipient: ORDER_RECIPIENT,
      },
      405
    );
  }

  let body;
  try {
    const ct = (req.headers.get("content-type") || "").toLowerCase();
    if (ct.includes("application/x-www-form-urlencoded")) {
      const params = new URLSearchParams(await req.text());
      body = {
        name: params.get("name"),
        email: params.get("email"),
        company: params.get("company"),
        fax: params.get("fax"),
        shippingAddress: params.get("shippingAddress"),
        crueltyLevel: params.get("crueltyLevel"),
        notes: params.get("notes"),
        items: JSON.parse(params.get("itemsJson") || "[]"),
      };
    } else {
      body = await req.json();
    }
  } catch {
    return jsonResponse({ ok: false, error: "INVALID_PAYLOAD", message: "Request body must be valid JSON." }, 400);
  }

  const name = sanitizeText(body.name, 140);
  const email = sanitizeText(body.email, 160);
  const company = sanitizeText(body.company, 160);
  const poNumber = sanitizeText(body.poNumber, 80);
  const costCenter = sanitizeText(body.costCenter, 80);
  const fax = sanitizeText(body.fax, 60);
  const shippingAddress = sanitizeText(body.shippingAddress, 300);
  const crueltyLevel = Math.min(5, Math.max(1, Math.floor(Number(body.crueltyLevel ?? 5) || 5)));
  const notes = sanitizeText(body.notes, 1000);
  const promoCodeRaw = sanitizeText(body.promoCode, 40).toUpperCase();
  const items = normalizeItems(body.items);

  if (!name || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return jsonResponse(
      { ok: false, error: "VALIDATION_ERROR", message: "Please provide a valid customer name and email address." },
      400
    );
  }
  if (!shippingAddress) {
    return jsonResponse(
      { ok: false, error: "VALIDATION_ERROR", message: "Please provide a shipping / datacenter rack address." },
      400
    );
  }
  if (items.length === 0) {
    return jsonResponse(
      { ok: false, error: "EMPTY_ORDER", message: "Add at least one certified hardware appliance to your Form 88-B order." },
      400
    );
  }

  const env = typeof process !== "undefined" && process.env ? process.env : {};
  const recipient = sanitizeText(env.ORDER_TO_EMAIL || ORDER_RECIPIENT, 160);
  const subtotal = items.reduce((sum, i) => sum + i.lineTotal, 0);
  const promoDef = PROMO_CODES[promoCodeRaw] || null;
  const discount = promoDef ? promoDef.discountFor(subtotal) : 0;
  const promoCode = promoDef ? promoDef.code : "";
  const itemCount = items.reduce((sum, i) => sum + i.qty, 0);
  const total = Math.max(0, subtotal - discount) + FAX_HANDLING_FEE;
  const orderId = `ORD-1999-${crypto.randomBytes(4).toString("hex").toUpperCase()}`;

  const order = {
    orderId,
    submittedAt: new Date().toISOString(),
    recipient,
    name,
    email,
    company,
    poNumber,
    costCenter,
    fax,
    shippingAddress,
    crueltyLevel,
    notes,
    items,
    itemCount,
    subtotal,
    promoCode,
    discount,
    faxFee: FAX_HANDLING_FEE,
    total,
  };

  const emailContent = buildOrderEmailContent(order);
  const delivery = await dispatchEmail(order, emailContent);

  return jsonResponse({
    ok: true,
    orderId: order.orderId,
    submittedAt: order.submittedAt,
    recipient: order.recipient,
    itemCount: order.itemCount,
    subtotal: order.subtotal,
    promoCode: order.promoCode,
    discount: order.discount,
    faxFee: order.faxFee,
    total: order.total,
    items: order.items,
    emailDispatched: delivery.emailDispatched,
    provider: delivery.provider,
    ...(delivery.error ? { providerError: delivery.error } : {}),
    mailtoUrl: emailContent.mailtoUrl,
    message: delivery.emailDispatched
      ? `Form 88-B order ${order.orderId} emailed directly to ${order.recipient} via ${delivery.provider}.`
      : `Form 88-B order ${order.orderId} logged for ${order.recipient}. Configure Netlify Form Email Notifications (for hardware-order-form-88b -> ${order.recipient}) or set RESEND_API_KEY in Netlify environment variables for automatic email delivery, or click the pre-filled email button below.`,
  });
}

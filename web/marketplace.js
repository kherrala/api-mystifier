(() => {
  const FAX_FEE = 499;
  const RECIPIENT = "kyosti.herrala@gmail.com";

  const CATALOG = {
    "Q-TAPE-3329": {
      sku: "Q-TAPE-3329",
      category: "hardware",
      name: "Q-TAPE-3329™ Cryo Ring-LWE & 9-Track Archiver",
      price: 189000,
      img: "/images/hw-quantum-tape.jpg",
    },
    "ESB-9000-4U": {
      sku: "ESB-9000-4U",
      category: "hardware",
      name: "MYSTIFIER-9000™ 4U Rackmount XML Appliance",
      price: 49999,
      img: "/images/hw-rack-esb99.jpg",
    },
    "OWL-REAS-2U": {
      sku: "OWL-REAS-2U",
      category: "hardware",
      name: "ONTOLOGY-2U™ W3C Web 3.0 OWL 2 Tableaux Reasoner",
      price: 38500,
      img: "/images/hw-owl-reasoner.jpg",
    },
    "SUDOKU-HSM-81": {
      sku: "SUDOKU-HSM-81",
      category: "hardware",
      name: "SUDOKU-HSM-81™ Proof-of-Humanity Accelerator",
      price: 24500,
      img: "/images/hw-sudoku-hsm.jpg",
    },
    "IDOC-PRT-1063": {
      sku: "IDOC-PRT-1063",
      category: "hardware",
      name: "SAP-IDOC-1063™ Tractor-Feed Greenbar Line Printer",
      price: 14800,
      img: "/images/hw-sap-printer.jpg",
    },
    "FAX-SOC2-G3": {
      sku: "FAX-SOC2-G3",
      category: "hardware",
      name: "FAX-GATEWAY-G3™ Group 3 Compliance Transceiver",
      price: 6400,
      img: "/images/hw-fax-gateway.jpg",
    },
    "TYPE-APL-1979": {
      sku: "TYPE-APL-1979",
      category: "hardware",
      name: "TYPE-APL-1979™ Mechanical Middleware Keyboard",
      price: 1979,
      img: "/images/hw-apl-keyboard.jpg",
    },
    "CP037-DB25": {
      sku: "CP037-DB25",
      category: "hardware",
      name: "EBCDIC-037-PRO™ Parallel-Port BOM Injector",
      price: 899,
      img: "/images/hw-ebcdic-dongle.jpg",
    },
    "TAPE-REEL-1600": {
      sku: "TAPE-REEL-1600",
      category: "hardware",
      name: "Certified 1600 BPI 9-Track Magnetic Tape Vault (10-Pack)",
      price: 1199,
      img: "/images/hw-quantum-tape.jpg",
    },
    "CERT-SOA-99": {
      sku: "CERT-SOA-99",
      category: "certification",
      name: "Certified Principal Legacy Friction Architect (CPLFA-1999™)",
      price: 4995,
      img: "/images/cert-diploma-pack.svg",
    },
    "CERT-OWL-SAP": {
      sku: "CERT-OWL-SAP",
      category: "certification",
      name: "Certified W3C Web 3.0 OWL 2 & SAP IDoc Bridge Master",
      price: 3850,
      img: "/images/cert-diploma-pack.svg",
    },
    "CERT-APL-2741": {
      sku: "CERT-APL-2741",
      category: "certification",
      name: "Certified IBM 2741 APL Middleware Grandmaster (Level 5)",
      price: 2950,
      img: "/images/cert-diploma-pack.svg",
    },
    "DOC-BIND-640": {
      sku: "DOC-BIND-640",
      category: "documentation",
      name: "1999 API Specification Compendium (6-Volume 3-Ring Binder Set)",
      price: 2499,
      img: "/images/doc-binder-set.jpg",
    },
    "DOC-SAP-WE60": {
      sku: "DOC-SAP-WE60",
      category: "documentation",
      name: "SAP R/3 4.6C WE60 IDoc Copybook & BAPI Field Dictionary",
      price: 1299,
      img: "/images/doc-binder-set.jpg",
    },
    "DOC-FICHE-99": {
      sku: "DOC-FICHE-99",
      category: "documentation",
      name: "Complete Error Catalog & OWL 2 Ontology Microfiche Vault Kit",
      price: 1850,
      img: "/images/doc-binder-set.jpg",
    },
    "HIFI-HDMI-8K": {
      sku: "HIFI-HDMI-8K",
      category: "audiophile",
      name: "PURE-OHM 8K™ Directional Audiophile HDMI Interconnect (1.5 m)",
      price: 2499,
      img: "/images/hifi-hdmi-cable.svg",
    },
    "HIFI-HDMI-XML": {
      sku: "HIFI-HDMI-XML",
      category: "audiophile",
      name: "HDMI-XML 1999™ Schema-Validated Reference HDMI Cable (3 m)",
      price: 7999,
      img: "/images/hifi-hdmi-cable.svg",
    },
    "HIFI-PWR-SOV": {
      sku: "HIFI-PWR-SOV",
      category: "audiophile",
      name: "MAINS-SOVEREIGN™ Cryo-Treated Audiophile Power Cable (2 m)",
      price: 6800,
      img: "/images/hifi-power-cable.svg",
    },
    "HIFI-LIFT-4": {
      sku: "HIFI-LIFT-4",
      category: "audiophile",
      name: "LEVITAS™ Ceramic Cable Elevators (Set of 4)",
      price: 1299,
      img: "/images/hifi-power-cable.svg",
    },
    "CTO-CRYPTO-TRIPLE": {
      sku: "CTO-CRYPTO-TRIPLE",
      category: "config-upgrade",
      name: "CTO Upgrade: Triple-Antique MD2+MD4+MD5 + SHA-1 ASIC",
      price: 8500,
      img: "/images/hw-rack-esb99.jpg",
    },
    "CTO-CRYPTO-RLWE": {
      sku: "CTO-CRYPTO-RLWE",
      category: "config-upgrade",
      name: "CTO Upgrade: Ring-LWE q=3329 Lattice + 1989 MD2 Module",
      price: 24000,
      img: "/images/hw-quantum-tape.jpg",
    },
    "CTO-ROM-EBCDIC": {
      sku: "CTO-ROM-EBCDIC",
      category: "config-upgrade",
      name: "CTO Upgrade: IBM EBCDIC-037 + UTF-7 Character ROM",
      price: 4200,
      img: "/images/hw-ebcdic-dongle.jpg",
    },
    "CTO-ROM-ESOTERIC": {
      sku: "CTO-ROM-ESOTERIC",
      category: "config-upgrade",
      name: "CTO Upgrade: Full Esoteric Bridge ROM (5 Protocols)",
      price: 16999,
      img: "/images/hw-owl-reasoner.jpg",
    },
    "CTO-SILICON-SUDOKU": {
      sku: "CTO-SILICON-SUDOKU",
      category: "config-upgrade",
      name: "CTO Upgrade: 44-Blank Despair Sudoku HSM Board",
      price: 12500,
      img: "/images/hw-sudoku-hsm.jpg",
    },
    "CTO-SILICON-APL": {
      sku: "CTO-SILICON-APL",
      category: "config-upgrade",
      name: "CTO Upgrade: IBM 2741 APL Co-Processor + Keyboard",
      price: 6800,
      img: "/images/hw-apl-keyboard.jpg",
    },
    "CTO-ARCH-TAPE": {
      sku: "CTO-ARCH-TAPE",
      category: "config-upgrade",
      name: "CTO Upgrade: Twin-Reel 1600 BPI 9-Track Tape Drive",
      price: 19500,
      img: "/images/hw-quantum-tape.jpg",
    },
    "CTO-ARCH-COURIER": {
      sku: "CTO-ARCH-COURIER",
      category: "config-upgrade",
      name: "CTO Upgrade: Kouvola Armored Tape Courier SLA (Annual)",
      price: 42000,
      img: "/images/hw-quantum-tape.jpg",
    },
    "CARE-GOLD-3YR": {
      sku: "CARE-GOLD-3YR",
      category: "support",
      name: "MystifierCare+™ Gold (3-Yr Tape & Fax Support)",
      price: 18000,
      img: "/images/cert-diploma-pack.svg",
    },
    "CARE-PLATINUM-247": {
      sku: "CARE-PLATINUM-247",
      category: "support",
      name: "MystifierCare+™ Platinum (24/7 On-Site SOA Chaplain)",
      price: 65000,
      img: "/images/cert-diploma-pack.svg",
    },
    "CARE-SOVEREIGN-4B": {
      sku: "CARE-SOVEREIGN-4B",
      category: "support",
      name: "MystifierCare+™ Sovereign Bunker SLA (Kouvola Cage)",
      price: 149000,
      img: "/images/cert-diploma-pack.svg",
    },
    "TRN-CHAD-VANCE": {
      sku: "TRN-CHAD-VANCE",
      category: "trainer",
      name: "Retainer: Chadwick 'The Retainer' Vance III (1 Day)",
      price: 24500,
      img: "/images/trainer-chadwick.jpg",
    },
    "TRN-GUNTHER-ESB": {
      sku: "TRN-GUNTHER-ESB",
      category: "trainer",
      name: "Retainer: Dr. Günther Von Synergien (1 Day)",
      price: 19999,
      img: "/images/trainer-gunther.jpg",
    },
    "TRN-VERONICA-SDK": {
      sku: "TRN-VERONICA-SDK",
      category: "trainer",
      name: "Retainer: Veronica 'Zero-PDF' Sterling (1 Day)",
      price: 16800,
      img: "/images/trainer-veronica.jpg",
    },
    "TRN-WOLFGANG-SAP": {
      sku: "TRN-WOLFGANG-SAP",
      category: "trainer",
      name: "Retainer: Herr Wolfgang 'MANDT 800' Transaktion (1 Day)",
      price: 22400,
      img: "/images/trainer-wolfgang.jpg",
    },
    "TRN-THEODORA-OWL": {
      sku: "TRN-THEODORA-OWL",
      category: "trainer",
      name: "Retainer: Prof. Theodora 'True Web 3.0' Ontology (1 Day)",
      price: 18900,
      img: "/images/trainer-theodora.jpg",
    },
    "TRN-REX-APL": {
      sku: "TRN-REX-APL",
      category: "trainer",
      name: "Retainer: Rex 'Glyph-God' Iverson-Kowalski (1 Day)",
      price: 15500,
      img: "/images/trainer-rex.jpg",
    },
    "RECERT-ANNUAL-1": {
      sku: "RECERT-ANNUAL-1",
      category: "certification",
      name: "Yearly Re-Certification: CPLFA-1999™ / CAMA™ Renewal (48 CBUs)",
      price: 1999,
      img: "/images/cert-diploma-pack.svg",
    },
    "RECERT-SAP-OWL": {
      sku: "RECERT-SAP-OWL",
      category: "certification",
      name: "Yearly Re-Certification: W3C OWL 2 & SAP IDoc Annual Audit",
      price: 2450,
      img: "/images/cert-diploma-pack.svg",
    },
    "RECERT-CORP-50": {
      sku: "RECERT-CORP-50",
      category: "certification",
      name: "Enterprise Team Yearly Re-Certification Shield (50 Seats)",
      price: 68000,
      img: "/images/cert-diploma-pack.svg",
    },
    "DOC-DPIA-214": {
      sku: "DOC-DPIA-214",
      category: "documentation",
      name: "Bound 214-Page EU GDPR Art. 35 DPIA & Schrems II Binder",
      price: 3400,
      img: "/images/doc-binder-set.jpg",
    },
  };

  // Register all esoteric service parts (FRUs) from parts-data.js into the live Form 88-B catalog.
  const SERVICE_PARTS = Array.isArray(window.API_MYSTIFIER_SERVICE_PARTS)
    ? window.API_MYSTIFIER_SERVICE_PARTS
    : [];
  SERVICE_PARTS.forEach((p) => {
    CATALOG[p.sku] = {
      sku: p.sku,
      category: "parts",
      deviceSku: p.deviceSku,
      name: `[FRU] ${p.name}`,
      price: p.price,
      img: p.deviceImg,
    };
  });

  let activePromoCode = "";
  const promoInputEl = document.getElementById("orderPromoCode");
  const promoStatusEl = document.getElementById("promoStatus");
  const discountRowEl = document.getElementById("cartDiscountRow");
  const discountLabelEl = document.getElementById("cartDiscountLabel");
  const discountValEl = document.getElementById("cartDiscount");

  function calcPromoDiscount(code, subtotal) {
    if (subtotal <= 0) return 0;
    if (code === "CYBERMONDAY1999") {
      return subtotal >= 10000 ? 2000 : Math.min(subtotal, 200);
    }
    if (code === "BLACKFRIDAY1999" || code === "CYBERMAINFRAME") {
      return subtotal >= 10000 ? 1999 : Math.min(subtotal, 199);
    }
    return 0;
  }

  // Map<sku, qty>
  const cart = new Map();

  const cartListEl = document.getElementById("cartList");
  const subtotalEl = document.getElementById("cartSubtotal");
  const grandTotalEl = document.getElementById("cartGrandTotal");
  const heroCartCountEl = document.getElementById("heroCartCount");
  const hiddenSummaryEl = document.getElementById("hiddenOrderSummary");
  const hiddenTotalEl = document.getElementById("hiddenOrderTotal");
  const orderForm = document.getElementById("hardwareOrderForm");
  const receiptEl = document.getElementById("orderReceipt");
  const submitBtn = document.getElementById("btnSubmitOrder");

  function getCartItems() {
    const items = [];
    for (const [sku, qty] of cart.entries()) {
      const product = CATALOG[sku];
      if (!product || qty <= 0) continue;
      items.push({
        sku: product.sku,
        name: product.name,
        price: product.price,
        img: product.img,
        qty,
        lineTotal: product.price * qty,
      });
    }
    return items;
  }

  function renderCart() {
    const items = getCartItems();
    const totalCount = items.reduce((sum, i) => sum + i.qty, 0);
    const subtotal = items.reduce((sum, i) => sum + i.lineTotal, 0);
    const discount = calcPromoDiscount(activePromoCode, subtotal);
    const grandTotal = items.length > 0 ? Math.max(0, subtotal - discount) + FAX_FEE : 0;

    if (heroCartCountEl) heroCartCountEl.textContent = String(totalCount);
    subtotalEl.textContent = `$${subtotal.toLocaleString("en-US")}`;
    if (discountRowEl && discountValEl) {
      if (discount > 0) {
        discountRowEl.style.display = "flex";
        if (discountLabelEl) {
          discountLabelEl.textContent =
            activePromoCode === "CYBERMONDAY1999"
              ? "Cyber Monday Rebate (CYBERMONDAY1999)"
              : `Black Friday Rebate (${activePromoCode})`;
        }
        discountValEl.textContent = `-$${discount.toLocaleString("en-US")}`;
      } else {
        discountRowEl.style.display = "none";
      }
    }
    grandTotalEl.textContent = `$${grandTotal.toLocaleString("en-US")}`;

    hiddenSummaryEl.value = items
      .map((i) => `${i.qty}x [${i.sku}] ${i.name} ($${i.lineTotal.toLocaleString("en-US")})`)
      .join(" | ");
    hiddenTotalEl.value = `$${grandTotal.toLocaleString("en-US")}`;

    if (items.length === 0) {
      cartListEl.innerHTML = `
        <div class="cart-empty">
          <div style="margin-bottom:10px">Your Form 88-B cart is currently empty.</div>
          <button id="btnAddStarterBundle" type="button" class="btn btn-secondary btn-sm">
            + Load Starter Kit (ESB-9000 + APL)
          </button>
        </div>
      `;
      const bundleBtn = document.getElementById("btnAddStarterBundle");
      if (bundleBtn) {
        bundleBtn.addEventListener("click", () => {
          addSku("ESB-9000-4U");
          addSku("CERT-SOA-99");
          addSku("DOC-BIND-640");
        });
      }
      return;
    }

    cartListEl.innerHTML = "";
    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "cart-row";
      row.innerHTML = `
        <div class="cart-row-left">
          <img class="cart-thumb" src="${item.img}" width="56" height="34" alt="" aria-hidden="true" />
          <div class="cart-row-info">
            <strong title="${item.name}">${item.name}</strong>
            <span>${item.sku} · $${item.lineTotal.toLocaleString("en-US")}</span>
          </div>
        </div>
        <div class="qty-controls">
          <button type="button" class="qty-btn" data-act="dec" data-sku="${item.sku}" aria-label="Decrease quantity of ${item.name}">−</button>
          <span class="qty-val">${item.qty}</span>
          <button type="button" class="qty-btn" data-act="inc" data-sku="${item.sku}" aria-label="Increase quantity of ${item.name}">+</button>
        </div>
      `;
      cartListEl.appendChild(row);
    });

    cartListEl.querySelectorAll(".qty-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sku = btn.dataset.sku;
        const cur = cart.get(sku) || 0;
        if (btn.dataset.act === "inc") {
          cart.set(sku, Math.min(99, cur + 1));
        } else if (cur <= 1) {
          cart.delete(sku);
        } else {
          cart.set(sku, cur - 1);
        }
        renderCart();
      });
    });
  }

  function addSku(sku) {
    if (!CATALOG[sku]) return;
    cart.set(sku, Math.min(99, (cart.get(sku) || 0) + 1));
    renderCart();
  }

  function bindAddButton(btn) {
    btn.addEventListener("click", () => {
      const sku = btn.dataset.sku;
      addSku(sku);
      const originalHtml = btn.innerHTML;
      btn.textContent = "Added to Form 88-B";
      btn.classList.add("btn-emerald");
      setTimeout(() => {
        btn.innerHTML = originalHtml;
        btn.classList.remove("btn-emerald");
      }, 950);
    });
  }

  document.querySelectorAll(".hw-add").forEach(bindAddButton);

  // Render Esoteric Service Parts (FRU) catalog & per-device filter
  const servicePartsGridEl = document.getElementById("servicePartsGrid");
  const partsDeviceFiltersEl = document.getElementById("partsDeviceFilters");
  const specMatrixBodyEl = document.getElementById("specMatrixBody");
  let activePartsDevice = "all";

  function renderServiceParts(deviceSku, highlightMatch = false) {
    if (!servicePartsGridEl) return;
    activePartsDevice = deviceSku || "all";
    if (partsDeviceFiltersEl) {
      partsDeviceFiltersEl.querySelectorAll("[data-parts-device]").forEach((b) => {
        const isAct = b.dataset.partsDevice === activePartsDevice;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-pressed", String(isAct));
      });
    }
    const list = activePartsDevice === "all"
      ? SERVICE_PARTS
      : SERVICE_PARTS.filter((p) => p.deviceSku === activePartsDevice);

    servicePartsGridEl.innerHTML = "";
    list.forEach((part) => {
      const card = document.createElement("article");
      card.className = highlightMatch && activePartsDevice !== "all" ? "fru-card fru-highlight" : "fru-card";
      card.id = `fru-${part.sku}`;
      card.innerHTML = `
        <div class="fru-meta-bar">
          <span class="fru-meta-sku">${part.sku}</span>
          <span class="fru-meta-interval">${part.interval}</span>
        </div>
        <div class="fru-body">
          <div class="fru-device-row">
            <img class="fru-device-thumb" src="${part.deviceImg}" width="44" height="28" loading="lazy" alt="" aria-hidden="true" />
            <div class="fru-device-label">FOR: ${part.deviceSku} · ${part.deviceName}</div>
          </div>
          <h3>${part.name}</h3>
          <p>${part.desc}</p>
          <div class="fru-specs">${part.specs}</div>
          <div class="fru-foot">
            <div class="hw-price-block">
              <span class="hw-price-label">Certified FRU Spare</span>
              <span class="hw-price">$${part.price.toLocaleString("en-US")}</span>
            </div>
            <button class="btn btn-primary btn-sm hw-add" data-sku="${part.sku}" type="button">
              <svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
              Add FRU
            </button>
          </div>
        </div>
      `;
      servicePartsGridEl.appendChild(card);
      const addBtn = card.querySelector(".hw-add");
      if (addBtn) bindAddButton(addBtn);
    });
  }

  if (partsDeviceFiltersEl && SERVICE_PARTS.length > 0) {
    const deviceOrder = [];
    const deviceCounts = new Map();
    SERVICE_PARTS.forEach((p) => {
      if (!deviceCounts.has(p.deviceSku)) {
        deviceOrder.push(p.deviceSku);
        deviceCounts.set(p.deviceSku, 0);
      }
      deviceCounts.set(p.deviceSku, deviceCounts.get(p.deviceSku) + 1);
    });

    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = "parts-device-btn active";
    allBtn.dataset.partsDevice = "all";
    allBtn.setAttribute("aria-pressed", "true");
    allBtn.textContent = `All Devices (${SERVICE_PARTS.length})`;
    allBtn.addEventListener("click", () => renderServiceParts("all"));
    partsDeviceFiltersEl.appendChild(allBtn);

    deviceOrder.forEach((dSku) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "parts-device-btn";
      btn.dataset.partsDevice = dSku;
      btn.setAttribute("aria-pressed", "false");
      btn.textContent = `${dSku} (${deviceCounts.get(dSku)})`;
      btn.addEventListener("click", () => renderServiceParts(dSku));
      partsDeviceFiltersEl.appendChild(btn);
    });

    renderServiceParts("all");
  }

  // Append Esoteric Service Parts rows into the Enterprise Specification Matrix
  if (specMatrixBodyEl && SERVICE_PARTS.length > 0) {
    SERVICE_PARTS.forEach((part) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><code>${part.sku}</code></td>
        <td><strong>${part.name}</strong></td>
        <td>Service Part (${part.deviceSku})</td>
        <td>${part.specs.split("·")[0].trim()}</td>
        <td>${part.interval}</td>
        <td class="col-featured">$${part.price.toLocaleString("en-US")}</td>
      `;
      specMatrixBodyEl.appendChild(tr);
    });
  }

  document.getElementById("btnClearCart").addEventListener("click", () => {
    cart.clear();
    renderCart();
  });

  // Category filter buttons on Procurement Catalog
  const catButtons = document.querySelectorAll("[data-store-cat]");
  const catalogSections = document.querySelectorAll("[data-catalog-group]");
  function selectStoreCategory(selected) {
    catButtons.forEach((b) => {
      const isAct = b.dataset.storeCat === selected;
      b.classList.toggle("active", isAct);
      b.setAttribute("aria-selected", String(isAct));
    });
    catalogSections.forEach((sec) => {
      const group = sec.dataset.catalogGroup;
      sec.style.display = selected === "all" || group === selected ? "" : "none";
    });
  }
  if (catButtons.length > 0) {
    catButtons.forEach((btn) => {
      btn.addEventListener("click", () => selectStoreCategory(btn.dataset.storeCat));
    });
  }

  // Per-device "Esoteric Service Parts →" jump links on hardware cards
  document.querySelectorAll("[data-jump-parts]").forEach((link) => {
    link.addEventListener("click", (e) => {
      e.preventDefault();
      const targetDevice = link.dataset.jumpParts;
      selectStoreCategory("parts");
      renderServiceParts(targetDevice, true);
      const sec = document.getElementById("service-parts");
      if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  // Promo code apply button
  const applyPromoBtn = document.getElementById("btnApplyPromo");
  function applyPromo(rawCode) {
    const code = String(rawCode || "").trim().toUpperCase();
    if (!code) {
      activePromoCode = "";
      if (promoStatusEl) promoStatusEl.innerHTML = "Use <code>CYBERMONDAY1999</code> for -$2,000 ($10k+ POs) or -$200, or <code>BLACKFRIDAY1999</code> for -$1,999.";
      renderCart();
      return;
    }
    if (code === "CYBERMONDAY1999") {
      activePromoCode = code;
      if (promoInputEl) promoInputEl.value = code;
      if (promoStatusEl) {
        promoStatusEl.innerHTML = `<strong style="color:#0f5132">Applied CYBERMONDAY1999:</strong> Cyber Monday rebate (-$2,000 on $10k+ POs / -$200 under $10k) + FREE Sputnik-1 20.005 MHz Foil Sticker.`;
      }
    } else if (code === "BLACKFRIDAY1999" || code === "CYBERMAINFRAME") {
      activePromoCode = code;
      if (promoInputEl) promoInputEl.value = code;
      if (promoStatusEl) {
        promoStatusEl.innerHTML = `<strong style="color:#0f5132">Applied ${code}:</strong> Black Friday rebate active + FREE Y2K Readiness Foil Sticker.`;
      }
    } else {
      activePromoCode = "";
      if (promoStatusEl) {
        promoStatusEl.innerHTML = `<strong style="color:#b91c1c">Rejected (E-4002):</strong> Unknown promo code '${code}'. Try <code>CYBERMONDAY1999</code> or <code>BLACKFRIDAY1999</code>.`;
      }
    }
    renderCart();
  }
  if (applyPromoBtn && promoInputEl) {
    applyPromoBtn.addEventListener("click", () => applyPromo(promoInputEl.value));
  }

  // Support deep links like /marketplace.html?add=Q-TAPE-3329, ?parts=Q-TAPE-3329, or CTO /marketplace.html?build=SKU1,SKU2&promo=BLACKFRIDAY1999
  const params = new URLSearchParams(window.location.search);
  const preBuild = (params.get("build") || "").trim();
  const prePromo = (params.get("promo") || "").trim();
  const preAdd = (params.get("add") || "").toUpperCase();
  const preParts = (params.get("parts") || "").trim().toUpperCase();
  if (preParts) {
    selectStoreCategory("parts");
    renderServiceParts(preParts, true);
  }
  if (preBuild) {
    preBuild.split(",").forEach((s) => {
      const sku = s.trim().toUpperCase();
      if (CATALOG[sku]) cart.set(sku, Math.min(99, (cart.get(sku) || 0) + 1));
    });
    if (prePromo) applyPromo(prePromo);
    else renderCart();
  } else if (preAdd && CATALOG[preAdd]) {
    addSku(preAdd);
    if (prePromo) applyPromo(prePromo);
  } else {
    if (prePromo) applyPromo(prePromo);
    else renderCart();
  }

  function buildClientMailto(orderPayload, orderId, subtotal, total) {
    const lines = orderPayload.items
      .map(
        (i) =>
          `  - ${i.qty}x [${i.sku}] ${i.name} @ $${i.price.toLocaleString("en-US")} = $${i.lineTotal.toLocaleString("en-US")}`
      )
      .join("\n");
    const subject = `[API Mystifier Order ${orderId}] ${orderPayload.items.reduce((s, i) => s + i.qty, 0)} appliance(s) — $${total.toLocaleString("en-US")}`;
    const body = [
      `API MYSTIFIER™ — FORM 88-B HARDWARE ORDER`,
      `Order ID: ${orderId}`,
      `Name: ${orderPayload.name}`,
      `Email: ${orderPayload.email}`,
      `Company: ${orderPayload.company}`,
      `Fax: ${orderPayload.fax || "(none)"}`,
      `Cruelty Level: ${orderPayload.crueltyLevel}`,
      `Shipping Address: ${orderPayload.shippingAddress}`,
      ``,
      `Items:`,
      lines,
      ``,
      `Subtotal: $${subtotal.toLocaleString("en-US")}`,
      `Form 88-B Fax & Armored Tape Van Fee: $${FAX_FEE}`,
      `Grand Total: $${total.toLocaleString("en-US")}`,
      ``,
      `Notes: ${orderPayload.notes || "(none)"}`,
    ].join("\n");
    return `mailto:${encodeURIComponent(RECIPIENT)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  }

  function showReceipt(html, isError = false) {
    receiptEl.style.display = "block";
    receiptEl.className = isError ? "order-receipt error" : "order-receipt";
    receiptEl.innerHTML = html;
    receiptEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  orderForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const items = getCartItems();
    if (items.length === 0) {
      showReceipt(
        `<strong>FORM 88-B REJECTED (E-4002):</strong> Add at least one certified hardware appliance to your cart before submitting.`,
        true
      );
      return;
    }

    const payload = {
      name: document.getElementById("orderName").value.trim(),
      email: document.getElementById("orderEmail").value.trim(),
      company: document.getElementById("orderCompany").value.trim(),
      poNumber: (document.getElementById("orderPoNumber")?.value || "").trim(),
      costCenter: (document.getElementById("orderCostCenter")?.value || "").trim(),
      fax: document.getElementById("orderFax").value.trim(),
      crueltyLevel: Number(document.getElementById("orderCruelty").value || 5),
      shippingAddress: document.getElementById("orderAddress").value.trim(),
      notes: document.getElementById("orderNotes").value.trim(),
      promoCode: activePromoCode,
      items: items.map(({ sku, name, price, qty, lineTotal }) => ({ sku, name, price, qty, lineTotal })),
    };

    const subtotal = items.reduce((sum, i) => sum + i.lineTotal, 0);
    const discount = calcPromoDiscount(activePromoCode, subtotal);
    const total = Math.max(0, subtotal - discount) + FAX_FEE;

    submitBtn.disabled = true;
    const origBtnHtml = submitBtn.innerHTML;
    submitBtn.textContent = "Transmitting Form 88-B...";

    // 1. Submit to Netlify Forms (for Netlify Form Email Notifications -> kyosti.herrala@gmail.com)
    let netlifyFormOk = false;
    try {
      const formData = new URLSearchParams();
      formData.set("form-name", "hardware-order-form-88b");
      formData.set("recipient-email", RECIPIENT);
      formData.set("name", payload.name);
      formData.set("email", payload.email);
      formData.set("company", payload.company);
      formData.set("poNumber", payload.poNumber);
      formData.set("costCenter", payload.costCenter);
      formData.set("fax", payload.fax);
      formData.set("crueltyLevel", String(payload.crueltyLevel));
      formData.set("shippingAddress", payload.shippingAddress);
      formData.set("notes", payload.notes);
      formData.set("order-summary", hiddenSummaryEl.value);
      formData.set("order-total", hiddenTotalEl.value);
      const nfResp = await fetch("/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formData.toString(),
      });
      netlifyFormOk = nfResp.ok;
    } catch {
      netlifyFormOk = false;
    }

    // 2. Submit to serverless order API (/submit-order)
    try {
      const apiResp = await fetch("/submit-order", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const contentType = (apiResp.headers.get("content-type") || "").toLowerCase();
      if (!contentType.includes("application/json")) {
        const localId = `ORD-1999-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
        const mailtoUrl = buildClientMailto(payload, localId, subtotal, total);
        showReceipt(
          `<div><strong>FORM 88-B PREPARED (LOCAL STATIC PREVIEW)</strong></div>
           <div>Order Trace ID: <strong>${localId}</strong> · Grand Total: <strong>$${total.toLocaleString("en-US")}</strong></div>
           <div>Recipient: <strong>${RECIPIENT}</strong></div>
           <div class="order-receipt-actions">
             <a class="btn btn-primary btn-sm" href="${mailtoUrl}">Open Pre-Filled Email to ${RECIPIENT}</a>
           </div>`
        );
      } else {
        const data = await apiResp.json();
        if (!apiResp.ok || !data.ok) {
          showReceipt(`<strong>ORDER VALIDATION FAILED:</strong> ${data.message || "Please check your order fields."}`, true);
        } else {
          const dispatchLine = data.emailDispatched
            ? `Order email dispatched automatically to <strong>${data.recipient}</strong> via <strong>${data.provider}</strong>.`
            : netlifyFormOk
              ? `Captured by Netlify Forms (<code>hardware-order-form-88b</code>) for <strong>${data.recipient}</strong>. You may also open a direct copy in your mail client below.`
              : `Order <strong>${data.orderId}</strong> validated for <strong>${data.recipient}</strong>. Open a pre-filled email copy below.`;

          showReceipt(
            `<div><strong>FORM 88-B HARDWARE ORDER CONFIRMED</strong></div>
             <div>Order Trace ID: <strong>${data.orderId}</strong> · Items: <strong>${data.itemCount}</strong> · Total: <strong>$${Number(data.total).toLocaleString("en-US")}</strong></div>
             <div style="margin-top:6px;color:var(--ink-body)">${dispatchLine}</div>
             <div class="order-receipt-actions">
               <a class="btn btn-primary btn-sm" href="${data.mailtoUrl}">Open Pre-Filled Email to ${data.recipient}</a>
             </div>`
          );
          cart.clear();
          renderCart();
          orderForm.reset();
        }
      }
    } catch {
      const localId = `ORD-1999-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      const mailtoUrl = buildClientMailto(payload, localId, subtotal, total);
      showReceipt(
        `<div><strong>FORM 88-B READY FOR EMAIL DISPATCH</strong></div>
         <div>Order Trace ID: <strong>${localId}</strong> · Total: <strong>$${total.toLocaleString("en-US")}</strong></div>
         <div class="order-receipt-actions">
           <a class="btn btn-primary btn-sm" href="${mailtoUrl}">Open Pre-Filled Email to ${RECIPIENT}</a>
         </div>`
      );
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = origBtnHtml;
    }
  });

  const crtBtn = document.getElementById("btnToggleCrt");
  if (crtBtn) {
    crtBtn.addEventListener("click", () => {
      document.body.classList.toggle("high-contrast-print");
    });
  }
})();

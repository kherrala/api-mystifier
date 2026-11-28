(() => {
  const CHASSIS = {
    "ESB-9000-4U": {
      sku: "ESB-9000-4U",
      name: "MYSTIFIER-9000™ 4U Rackmount XML Appliance",
      price: 49999,
      weightKg: 42,
      watts: 1999,
      img: "/images/hw-rack-esb99.jpg",
    },
    "OWL-REAS-2U": {
      sku: "OWL-REAS-2U",
      name: "ONTOLOGY-2U™ W3C Web 3.0 OWL 2 Tableaux Reasoner",
      price: 38500,
      weightKg: 26,
      watts: 1150,
      img: "/images/hw-owl-reasoner.jpg",
    },
    "Q-TAPE-3329": {
      sku: "Q-TAPE-3329",
      name: "Q-TAPE-3329™ 15 mK Cryo Ring-LWE & 9-Track Tower",
      price: 189000,
      weightKg: 340,
      watts: 4800,
      img: "/images/hw-quantum-tape.jpg",
    },
  };

  const UPGRADES = {
    STD: { label: "Standard Baseline", price: 0, kg: 0, w: 0 },
    "CTO-CRYPTO-TRIPLE": { label: "Triple-Antique MD2+MD4+MD5 ASIC", price: 8500, kg: 2, w: 120 },
    "CTO-CRYPTO-RLWE": { label: "Ring-LWE q=3329 + 1989 MD2 Module", price: 24000, kg: 4, w: 280 },
    "CTO-ROM-EBCDIC": { label: "IBM EBCDIC-037 + UTF-7 ROM", price: 4200, kg: 1, w: 40 },
    "CTO-ROM-ESOTERIC": { label: "Complete Esoteric Bridge ROM (5 Protocols)", price: 16999, kg: 2, w: 95 },
    "CTO-SILICON-SUDOKU": { label: "44-Blank Despair Sudoku HSM Board", price: 12500, kg: 3, w: 180 },
    "CTO-SILICON-APL": { label: "IBM 2741 APL Co-Processor + Keyboard", price: 6800, kg: 5, w: 65 },
    "CTO-ARCH-TAPE": { label: "Twin-Reel 1600 BPI 9-Track Drive", price: 19500, kg: 28, w: 410 },
    "CTO-ARCH-COURIER": { label: "Kouvola Armored Tape Courier SLA", price: 42000, kg: 0, w: 0 },
    "CARE-GOLD-3YR": { label: "MystifierCare+™ Gold (3-Yr Tape & Fax)", price: 18000, kg: 0, w: 0 },
    "CARE-PLATINUM-247": { label: "MystifierCare+™ Platinum (24/7 SOA Chaplain)", price: 65000, kg: 0, w: 0 },
    "CARE-SOVEREIGN-4B": { label: "MystifierCare+™ Sovereign Bunker SLA", price: 149000, kg: 0, w: 0 },
  };

  const ADDONS = {
    "IDOC-PRT-1063": { label: "SAP-IDOC-1063™ Greenbar Printer", price: 14800, kg: 54, w: 620 },
    "FAX-SOC2-G3": { label: "FAX-GATEWAY-G3™ SOC 2 Fax", price: 6400, kg: 11, w: 190 },
    "CP037-DB25": { label: "EBCDIC-037-PRO™ DB-25 Dongle", price: 899, kg: 1, w: 5 },
    "DOC-BIND-640": { label: "1999 API Spec (6-Vol Binders)", price: 2499, kg: 18, w: 0 },
    "DOC-SAP-WE60": { label: "SAP WE60 IDoc Copybook Atlas", price: 1299, kg: 3, w: 0 },
    "CERT-SOA-99": { label: "CPLFA-1999™ Architect Exam Voucher", price: 4995, kg: 0, w: 0 },
  };

  const state = {
    chassis: "ESB-9000-4U",
    crypto: "STD",
    rom: "STD",
    silicon: "STD",
    storage: "STD",
    care: "STD",
    addons: new Set(),
    bfPromo: true,
  };

  function render() {
    const base = CHASSIS[state.chassis];
    const groups = [state.crypto, state.rom, state.silicon, state.storage, state.care];

    let subtotal = base.price;
    let weightKg = base.weightKg;
    let watts = base.watts;
    const recapItems = [[base.name, `$${base.price.toLocaleString("en-US")}`]];

    for (const key of groups) {
      if (key !== "STD" && UPGRADES[key]) {
        const u = UPGRADES[key];
        subtotal += u.price;
        weightKg += u.kg;
        watts += u.w;
        recapItems.push([u.label, `+$${u.price.toLocaleString("en-US")}`]);
      }
    }
    for (const sku of state.addons) {
      const a = ADDONS[sku];
      if (!a) continue;
      subtotal += a.price;
      weightKg += a.kg;
      watts += a.w;
      recapItems.push([a.label, `+$${a.price.toLocaleString("en-US")}`]);
    }

    const discount = state.bfPromo ? (subtotal >= 10000 ? 1999 : Math.min(subtotal, 199)) : 0;
    const finalTotal = Math.max(0, subtotal - discount);
    const monthly = Math.round(finalTotal / 36);
    const crueltyTier =
      state.chassis === "Q-TAPE-3329" || state.care === "CARE-SOVEREIGN-4B" || state.rom === "CTO-ROM-ESOTERIC"
        ? "Level 5+"
        : state.crypto !== "STD" || state.silicon !== "STD"
          ? "Level 5"
          : "Level 4";

    document.getElementById("ctoPreviewImg").src = base.img;
    document.getElementById("ctoTitle").textContent = base.name;
    document.getElementById("ctoWeight").textContent = `${weightKg} kg`;
    document.getElementById("ctoPower").textContent = `${watts.toLocaleString("en-US")} W`;
    document.getElementById("ctoCruelty").textContent = crueltyTier;

    document.getElementById("ctoRecap").innerHTML = recapItems
      .map(([lbl, pr]) => `<li><span>${lbl}</span><strong>${pr}</strong></li>`)
      .join("");

    const msrpEl = document.getElementById("ctoMsrp");
    const badgeEl = document.getElementById("ctoBfBadge");
    if (discount > 0) {
      msrpEl.textContent = `$${subtotal.toLocaleString("en-US")}`;
      msrpEl.style.display = "inline";
      badgeEl.style.display = "inline-block";
    } else {
      msrpEl.style.display = "none";
      badgeEl.style.display = "none";
    }
    document.getElementById("ctoTotal").textContent = `$${finalTotal.toLocaleString("en-US")}`;
    document.getElementById("ctoLease").textContent = `Or $${monthly.toLocaleString("en-US")}/mo for 36 mos. via Net-180 Mainframe Lease*`;
  }

  document.querySelectorAll("[data-radio-group]").forEach((container) => {
    const group = container.dataset.radioGroup;
    container.querySelectorAll(".config-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        container.querySelectorAll(".config-opt").forEach((b) => b.classList.remove("selected"));
        btn.classList.add("selected");
        state[group] = btn.dataset.val;
        render();
      });
    });
  });

  document.querySelectorAll("[data-addon]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sku = btn.dataset.addon;
      if (state.addons.has(sku)) {
        state.addons.delete(sku);
        btn.classList.remove("selected");
      } else {
        state.addons.add(sku);
        btn.classList.add("selected");
      }
      render();
    });
  });

  const bfBtn = document.getElementById("btnToggleBfPromo");
  if (bfBtn) {
    bfBtn.addEventListener("click", () => {
      state.bfPromo = !state.bfPromo;
      bfBtn.classList.toggle("selected", state.bfPromo);
      bfBtn.setAttribute("aria-pressed", String(state.bfPromo));
      render();
    });
  }

  document.getElementById("btnSendBuildToForm88B").addEventListener("click", () => {
    const skus = [state.chassis];
    for (const k of [state.crypto, state.rom, state.silicon, state.storage, state.care]) {
      if (k !== "STD") skus.push(k);
    }
    for (const a of state.addons) skus.push(a);
    const payload = {
      skus,
      promoCode: state.bfPromo ? "BLACKFRIDAY1999" : "",
    };
    try {
      sessionStorage.setItem("mystifier_cto_build", JSON.stringify(payload));
    } catch {}
    const q = new URLSearchParams();
    q.set("build", skus.join(","));
    if (state.bfPromo) q.set("promo", "BLACKFRIDAY1999");
    window.location.href = `/marketplace.html?${q.toString()}#order-form`;
  });

  render();
})();

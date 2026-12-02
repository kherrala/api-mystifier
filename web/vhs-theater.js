(() => {
  const TAPES = [
    {
      id: "mystifier9000",
      category: "briefing",
      categoryLabel: "PRODUCT BRIEFING",
      duration: "01:06",
      tapeCode: "TAPE #87-01 · OCT 14 1987 · SP",
      shortTitle: "MYSTIFIER-9000™ & Q-TAPE-3329™ Marzelvane Briefing",
      title: "The MYSTIFIER-9000™ & Q-TAPE-3329™ Retro-Encabulation Briefing",
      presenter: 'Chuck "Synergy" Henderson — Principal Director, Interoperability Friction (1987)',
      desc: "Chuck explains how six hydrocoptic lattice marzelvanes and a Helium-3 panendermic capstan eliminate RESTful side-fumbling forever.",
      poster: "/images/vhs-poster-chuck.jpg",
      youtubeId: "Bzlo8371XLU",
      ctaHref: "/marketplace.html?parts=Q-TAPE-3329#service-parts",
      ctaLabel: "Order Featured Hardware & Marzelvanes →",
    },
    {
      id: "web3sudoku",
      category: "briefing",
      categoryLabel: "PRODUCT BRIEFING",
      duration: "01:15",
      tapeCode: "TAPE #88-02 · MAR 22 1988 · SP",
      shortTitle: "ONTOLOGY-2U™ & SUDOKU-HSM-81™ Web 3.0 Showcase",
      title: "ONTOLOGY-2U™ & SUDOKU-HSM-81™ — True Web 3.0 Showcase",
      presenter: "Brenda Kowalski-Vance — VP, Semantic Web 3.0 & Proof-of-Humanity Hardware (1988)",
      desc: "Brenda demonstrates the spurving tableaux bearing, the E-4504 anti-blockchain trip breaker, and the 81-cell ambifacient amber LED Sudoku matrix.",
      poster: "/images/vhs-poster-brenda.jpg",
      youtubeId: "uy_kWQgy2Q0",
      ctaHref: "/marketplace.html?parts=OWL-REAS-2U#service-parts",
      ctaLabel: "Inspect OWL-2U & Sudoku FRU Parts →",
    },
    {
      id: "acoustics",
      category: "briefing",
      categoryLabel: "PRODUCT BRIEFING",
      duration: "01:18",
      tapeCode: "TAPE #86-03 · NOV 06 1986 · SP",
      shortTitle: "98 dB of Compliance — SAP Greenbar, Fax & APL Slam Key",
      title: "98 Decibels of Compliance — SAP-IDOC-1063™, Fax & APL Slam Key",
      presenter: 'Dr. Arthur "Greenbar" Pendelton — Chief Peripheral Acoustics Architect (1986)',
      desc: "Dr. Pendelton proves why silent HTTPS fails governance, showcasing the 98 dB SDATA hammer bank, V.17 screech horn, and 180 g crimson 200 OK slam switch.",
      poster: "/images/vhs-poster-arthur.jpg",
      youtubeId: "B3hGgyXeEPY",
      ctaHref: "/marketplace.html?parts=IDOC-PRT-1063#service-parts",
      ctaLabel: "Browse Peripheral Service Parts →",
    },
    {
      id: "audiophile",
      category: "briefing",
      categoryLabel: "PRODUCT BRIEFING",
      duration: "01:01",
      tapeCode: "TAPE #89-04 · MAY 18 1989 · SP",
      shortTitle: "Zero Electron Anxiety — MAINS-SOVEREIGN™ & HDMI-XML",
      title: "Zero Electron Anxiety — MAINS-SOVEREIGN™, HDMI-XML & Levitation",
      presenter: 'Biff "Bandwidth" Vance-Kowalski — SVP, Executive Interconnects & Power Sovereignty (1989)',
      desc: "Biff presents our 11 kg cryo-treated power cable shielded in Group 3 thermal fax paper, 1.8 s 'more analogue' SOAP HDMI, and hand-thrown Kouvola ceramic cable elevators.",
      poster: "/images/vhs-poster-biff.jpg",
      youtubeId: "DeDYFPrfPv4",
      ctaHref: "/marketplace.html#catalog",
      ctaLabel: "Shop Audiophile Interconnects →",
    },
    {
      id: "ebcdicvault",
      category: "briefing",
      categoryLabel: "PRODUCT BRIEFING",
      duration: "01:04",
      tapeCode: "TAPE #85-05 · SEP 19 1985 · SP",
      shortTitle: "EBCDIC-037 & 9-Track Governance — BOM & Tape Vaults",
      title: "EBCDIC-037 & 9-Track Governance — BOM Injection & Tape Vaults",
      presenter: 'Gordon "EBCDIC" McAllister — Senior Mainframe Fellow, Encoding & Tape Vaults (1985)',
      desc: "Gordon walks through our 4.77 MHz EF BB BF crystal oscillator, clattering 0E/0F mercury reed relays, 24K Centronics shear bolts, and 18 kg Kouvola degaussing wand.",
      poster: "/images/vhs-poster-gordon.jpg",
      youtubeId: "NalJTzO1BVE",
      ctaHref: "/marketplace.html?parts=CP037-DB25#service-parts",
      ctaLabel: "Inspect EBCDIC & Tape Vault FRUs →",
    },
    {
      id: "testimonial-globalbank",
      category: "testimonial",
      categoryLabel: "CUSTOMER TESTIMONIAL",
      duration: "00:48",
      tapeCode: "TAPE #87-T1 · DEC 03 1987 · SP",
      shortTitle: "GlobalBank Holdings: Saving a $14.2M Consulting Pipeline",
      title: "Customer Testimonial: GlobalBank Holdings (Cruelty Level 5)",
      presenter: 'Chadwick "The Retainer" Vance III — Advisory Partner, GlobalBank Engagement (1987)',
      desc: "How locking Cruelty Level 5 with the brass keylock rescued GlobalBank from a 4-minute REST intern and restored 11-month enterprise onboarding.",
      poster: "/images/vhs-poster-harold.jpg",
      youtubeId: "X5RHyrq0yZ4",
      ctaHref: "/marketplace.html?parts=ESB-9000-4U#service-parts",
      ctaLabel: "Inspect MYSTIFIER-9000™ Parts →",
    },
    {
      id: "testimonial-nordic",
      category: "testimonial",
      categoryLabel: "CUSTOMER TESTIMONIAL",
      duration: "00:45",
      tapeCode: "TAPE #88-T2 · AUG 11 1988 · SP",
      shortTitle: "Nordic Sovereign Insurance: 98 dB Audits & Zero REST Calls",
      title: "Customer Testimonial: Nordic Sovereign Insurance Group",
      presenter: 'Veronica "Zero-PDF" Sterling — Director of Audit Governance, Kouvola Cage (1988)',
      desc: "How 18.4 kg specification binders, 98 dB greenbar IDocs, Group 3 SOC 2 faxing, and the 44-blank Sudoku gate eliminated unauthorized developers.",
      poster: "/images/vhs-poster-margaret.jpg",
      youtubeId: "tM8zwWUD4c8",
      ctaHref: "/marketplace.html?parts=FAX-SOC2-G3#service-parts",
      ctaLabel: "Inspect Fax & Printer FRUs →",
    },
    {
      id: "deepdive-crypto",
      category: "deepdive",
      categoryLabel: "TECH DEEP DIVE",
      duration: "00:59",
      tapeCode: "TAPE #86-D1 · FEB 17 1986 · SP",
      shortTitle: "Deep Dive 01: Ring-LWE (q=3329) Tunneled Inside 1989 MD2",
      title: "Tech Deep Dive 01: Ring-LWE Over RFC 1319 MD2 & 12-NS SOAP",
      presenter: "Dr. Günther Von Synergien — Distinguished Fellow, Cryptographic Friction (1986)",
      desc: "Chalkboard architecture breakdown of Z_3329[X]/(X^256+1) lattice handshakes, 15 mK sapphire MD2 Pi S-boxes, Z-to-A Exc-C14N, and 18.4x wire bloat.",
      poster: "/images/vhs-poster-walter.jpg",
      youtubeId: "ZTdKKTqOHdQ",
      ctaHref: "/docs.html",
      ctaLabel: "Read Wire Spec in Docs →",
    },
    {
      id: "deepdive-orbital",
      category: "deepdive",
      categoryLabel: "TECH DEEP DIVE",
      duration: "00:57",
      tapeCode: "TAPE #88-D2 · OCT 04 1988 · SP",
      shortTitle: "Deep Dive 02: CICS 4-Phase Locks, Sputnik NIP-16 & SAP IDoc",
      title: "Tech Deep Dive 02: CICS Chunked GET, 20.005 MHz & 1,063B SDATA",
      presenter: 'Herr Wolfgang "MANDT 800" Transaktion — Principal Architect, CICS & Orbital Telemetry (1988)',
      desc: "Tracing chunked HTTP GET-with-Body, 60-second lease locks, 20.005 MHz Sputnik-1 CRC-16-CCITT framing, and exact 524B/1,063B SAP R/3 padding.",
      poster: "/images/vhs-poster-kenji.jpg",
      youtubeId: "lo8TXbnYHvo",
      ctaHref: "/console.html",
      ctaLabel: "Test Live in API Console →",
    },
  ];

  const CATEGORIES = [
    { id: "all", label: `All Tapes (${TAPES.length})` },
    { id: "briefing", label: `Product Briefings (${TAPES.filter((t) => t.category === "briefing").length})` },
    { id: "testimonial", label: `Customer Testimonials (${TAPES.filter((t) => t.category === "testimonial").length})` },
    { id: "deepdive", label: `Tech Deep Dives (${TAPES.filter((t) => t.category === "deepdive").length})` },
  ];

  function initTheater(root) {
    const iframeEl = root.querySelector("[data-vhs-iframe]");
    const titleEl = root.querySelector("[data-vhs-title]");
    const presenterEl = root.querySelector("[data-vhs-presenter]");
    const descEl = root.querySelector("[data-vhs-desc]");
    const ctaEl = root.querySelector("[data-vhs-cta]");
    const ytLinkEl = root.querySelector("[data-vhs-yt-link]");
    const listEl = root.querySelector("[data-vhs-list]");
    const catBarEl = root.parentElement?.querySelector("[data-vhs-cats]") || root.querySelector("[data-vhs-cats]");
    if (!iframeEl || !listEl) return;

    let activeIdx = 0;
    let activeCat = "all";

    function renderList() {
      listEl.innerHTML = "";
      TAPES.forEach((tape, idx) => {
        if (activeCat !== "all" && tape.category !== activeCat) return;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = idx === activeIdx ? "vhs-tape-btn active" : "vhs-tape-btn";
        btn.dataset.vhsIdx = String(idx);
        btn.setAttribute("aria-pressed", String(idx === activeIdx));
        btn.innerHTML = `
          <img class="vhs-tape-thumb" src="${tape.poster}" width="96" height="72" loading="lazy" alt="${tape.presenter}" />
          <div>
            <span class="vhs-tape-meta"><span>${tape.categoryLabel} · ${tape.tapeCode.split("·")[0].trim()}</span><span>${tape.duration}</span></span>
            <span class="vhs-tape-title">${tape.shortTitle}</span>
            <span class="vhs-tape-desc">${tape.desc}</span>
          </div>
        `;
        btn.addEventListener("click", () => loadTape(idx, true));
        listEl.appendChild(btn);
      });
    }

    function loadTape(idx, autoPlay) {
      activeIdx = idx;
      const tape = TAPES[idx] || TAPES[0];
      listEl.querySelectorAll("[data-vhs-idx]").forEach((b) => {
        const isAct = Number(b.dataset.vhsIdx) === idx;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-pressed", String(isAct));
      });
      if (titleEl) titleEl.textContent = `${tape.categoryLabel} · ${tape.tapeCode}`;
      if (presenterEl) presenterEl.textContent = tape.presenter;
      if (descEl) descEl.textContent = tape.desc;
      if (ctaEl) {
        ctaEl.href = tape.ctaHref;
        ctaEl.textContent = tape.ctaLabel;
      }
      if (ytLinkEl) {
        ytLinkEl.href = `https://www.youtube.com/watch?v=${encodeURIComponent(tape.youtubeId)}`;
      }

      const nextSrc = `https://www.youtube-nocookie.com/embed/${encodeURIComponent(tape.youtubeId)}?rel=0&modestbranding=1${autoPlay ? "&autoplay=1" : ""}`;
      if (iframeEl.getAttribute("data-active-yt") !== nextSrc) {
        iframeEl.setAttribute("data-active-yt", nextSrc);
        iframeEl.title = tape.title;
        iframeEl.src = nextSrc;
      }
    }

    if (catBarEl) {
      catBarEl.innerHTML = "";
      CATEGORIES.forEach((cat) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = cat.id === activeCat ? "vhs-cat-btn active" : "vhs-cat-btn";
        btn.setAttribute("aria-pressed", String(cat.id === activeCat));
        btn.textContent = cat.label;
        btn.addEventListener("click", () => {
          activeCat = cat.id;
          catBarEl.querySelectorAll(".vhs-cat-btn").forEach((b) => {
            const isAct = b === btn;
            b.classList.toggle("active", isAct);
            b.setAttribute("aria-pressed", String(isAct));
          });
          const firstMatch = TAPES.findIndex((t) => activeCat === "all" || t.category === activeCat);
          if (firstMatch >= 0 && activeCat !== "all" && TAPES[activeIdx].category !== activeCat) {
            loadTape(firstMatch, false);
          }
          renderList();
        });
        catBarEl.appendChild(btn);
      });
    }

    renderList();
    loadTape(0, false);
  }

  document.querySelectorAll("[data-vhs-theater]").forEach(initTheater);
})();

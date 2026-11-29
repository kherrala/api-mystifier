// Knowledge base for the conference CEO: sentences scraped from this site's own pages,
// searched with keywords from the (Finnish) question. Used by conference.js.
//   MystifierKB.load()            -> Promise<number of sentences>
//   MystifierKB.search(text, n)   -> [{ text, page, score }]
(() => {
  "use strict";

  const PAGES = [
    "index.html", "services.html", "support.html", "coe.html", "trust.html", "marketplace.html",
    "legal.html", "dpia.html", "trainers.html", "consultant.html", "academy.html", "lms.html",
    "blog.html", "configure.html", "compliance.html", "docs.html",
  ];
  // Pages that render most of their text from JS: their data files hold the sentences.
  const SCRIPT_PAGE = {
    "app.js": "index.html", "blog-data.js": "blog.html", "consultants-data.js": "consultant.html", "lms.js": "lms.html",
    "academy.js": "academy.html", "dpia.js": "dpia.html", "films.js": "blog.html", "marketplace.js": "marketplace.html", "compliance.js": "compliance.html",
  };
  const SCRIPTS = ["compliance.js", "app.js", "blog-data.js", "consultants-data.js", "lms.js", "academy.js", "dpia.js", "films.js", "marketplace.js"];
  // The site's own disclaimers would break character.
  const OFF_CHARACTER = /satir|humorous|parody|fictional|fictitious|not a real|no real|joke|for entertainment/i;
  const BLOCKS = "p, li, td, dd, blockquote, figcaption, h2, h3, h4, summary";
  const MIN_LEN = 35;
  const MAX_LEN = 230;

  // Finnish stems -> English terms used on the site. Matching is by prefix, so "hinna" covers
  // "hinnat", "hinnoittelu" etc.
  const FI_EN = {
    hint: ["price", "pricing", "cost", "fee", "rebate", "discount", "eur", "invoice"], hinna: ["price", "pricing", "cost", "fee", "rebate", "discount", "eur", "invoice"], hinno: ["pricing", "price", "fee", "tier"],
    kallis: ["expensive", "price", "premium"], kallii: ["expensive", "price"], halpa: ["cheap", "discount"], halv: ["cheap", "discount"],
    maks: ["payment", "fee", "invoice", "pay"], lasku: ["invoice", "billing"], kustann: ["cost", "fee"],
    inflaat: ["inflation", "price"], raha: ["money", "revenue", "budget"], budjet: ["budget"], säästö: ["savings", "save"],
    voitto: ["profit", "revenue"], liikevaihto: ["revenue"], kasvu: ["growth", "scale"], kasva: ["growth", "scale"],
    alennus: ["discount", "sale"], ale: ["sale", "discount"], tarjous: ["offer", "deal", "sale"],
    tekoäly: ["ai", "intelligence", "llm", "neural"], tekoaly: ["ai", "intelligence", "llm"], kielimalli: ["llm", "model", "ai"],
    automaat: ["automation", "automatic"], robot: ["robot", "automation"],
    työ: ["job", "staff", "career", "employee"], tyo: ["job", "staff", "employee"], henkilö: ["staff", "people", "personnel"],
    rekry: ["hiring", "recruit", "career"], palkka: ["salary", "compensation"], irtisan: ["layoff", "termination"],
    osaa: ["skill", "expertise", "competence"], kouluta: ["training", "course", "trainer"], koulutu: ["training", "course", "curriculum"],
    kurssi: ["course", "lesson"], opisk: ["learn", "course", "student"], sertifi: ["certification", "certified", "certificate"],
    todistu: ["certificate", "certification"], konsult: ["consultant", "consulting"], kumppan: ["partner", "partnership"],
    turva: ["security", "secure", "safe"], tietoturv: ["security", "secure", "encryption"], hakker: ["attacker", "hacker", "breach"],
    hyökk: ["attack", "attacker"], vuoto: ["breach", "leak"], salaus: ["encryption", "cipher", "crypto"], salat: ["encrypted", "encryption"],
    avain: ["key", "keys"], varmen: ["certificate", "ca"], kvantt: ["quantum", "post-quantum"],
    tietosuoj: ["privacy", "gdpr", "dpia", "personal"], yksityis: ["privacy", "personal"], gdpr: ["gdpr", "privacy"],
    ilmasto: ["climate", "carbon", "emission"], ympärist: ["environment", "sustainability", "carbon"], ymparist: ["environment", "sustainability"],
    päästö: ["emission", "carbon"], paasto: ["emission", "carbon"], energia: ["energy", "power"], sähkö: ["power", "energy", "electric"],
    kestäv: ["sustainability", "sustainable", "durable"], kestav: ["sustainability", "sustainable"], vastuull: ["responsible", "sustainability"],
    pilvi: ["cloud"], pilve: ["cloud"], palvelin: ["server", "hosting"], konesali: ["datacenter", "data center", "bunker"],
    data: ["data"], tieto: ["data", "information"], tietokan: ["database", "xml"], varmuusk: ["backup"], nauha: ["tape"], arkist: ["archive"],
    asiaka: ["customer", "client"], asiakk: ["customer", "client"], käyttäj: ["user"], kayttaj: ["user"],
    tuki: ["support", "helpdesk"], tuke: ["support"], tuen: ["support"], palvelu: ["service", "support"], faksi: ["fax"], fax: ["fax"],
    posti: ["mail", "postal", "envelope"], kirje: ["letter", "mail"], puhelin: ["phone", "telephone"], soitt: ["call", "phone"],
    mobiil: ["mobile", "gsm", "sms"], kännyk: ["mobile", "gsm", "nmt"], tekstivie: ["sms", "gsm"], verkko: ["network", "web"],
    rajapin: ["api", "interface", "endpoint"], integraat: ["integration", "middleware"], välikerro: ["middleware"], ohjelmist: ["software"],
    sovellu: ["application", "app"], kehity: ["development", "developer"], kehittä: ["developer", "development"], koodi: ["code"],
    perintö: ["legacy", "mainframe"], vanha: ["legacy", "vintage", "classic"], vanhe: ["legacy"], moderni: ["modern", "modernization"],
    uusi: ["new", "next-generation"], uude: ["new"], tulevaisu: ["future", "roadmap"], tiekart: ["roadmap"], innovaat: ["innovation"],
    strategi: ["strategy", "strategic"], visio: ["vision"], johta: ["executive", "leadership", "governance"], hallin: ["governance", "management"],
    laatu: ["quality", "excellence"], laadu: ["quality"], erinom: ["excellence"], luotet: ["reliable", "reliability", "trust"], luottam: ["trust"],
    nopea: ["fast", "speed", "latency"], nopeu: ["speed", "latency", "performance"], hidas: ["slow", "latency"], viive: ["latency", "delay"],
    suoritusk: ["performance", "throughput"], skaalau: ["scale", "scalability"], virhe: ["error", "failure", "fault"], vika: ["fault", "failure", "outage"],
    katko: ["outage", "downtime"], saatav: ["availability", "uptime"], takuu: ["warranty", "guarantee", "sla"], sopimu: ["contract", "agreement", "terms"],
    laki: ["law", "legal", "compliance"], lain: ["law", "legal"], säänt: ["regulation", "compliance"], saant: ["regulation", "compliance"],
    vastuu: ["liability", "responsibility"], lisenss: ["license", "licensing"], standard: ["standard", "iso", "compliance"],
    terveys: ["health", "hipaa"], pankki: ["bank", "financial"], julkin: ["public", "government"], valtio: ["government", "public"],
    suomi: ["finland", "finnish"], suome: ["finland", "finnish"], euroop: ["europe", "eu", "european"], amerik: ["us", "american"],
    kaapel: ["cable", "hdmi"], ääni: ["audio", "sound"], aani: ["audio", "sound"], musiik: ["audio", "music"], hifi: ["audiophile", "hifi"],
    kauppa: ["store", "marketplace", "shop"], kaupa: ["store", "marketplace"], tuote: ["product"], tilau: ["order"], ostaa: ["buy", "purchase"],
    ketterä: ["agile", "safe", "scrum"], kettera: ["agile", "safe"], menetel: ["methodology", "process"], prosess: ["process", "methodology"],
    dokument: ["documentation", "manual"], ohje: ["instructions", "guide", "manual"], kilpail: ["competitor", "competition"],
    yksinker: ["simple", "simplicity"], monimutk: ["complex", "complexity", "enterprise"], selkeä: ["clear", "transparent"], läpinäk: ["transparent", "opaque"],
  };
  const STOP = new Set((
    "the and for with that this from are was were you your our their its has have had not but all any can will may into than then " +
    "they them there here what when which who why how also more most such only per via each every other these those over under " +
    "ja on ei se että etta tai kun jos niin kuin mitä mita miksi miten kuinka mikä mika onko ovatko ole olla oli ovat olet olen " +
    "te me he hän han sinä sina minä mina teidän teidan meidän meidan heidän heidan sen sitä sita tämä tama tätä tata nämä nama " +
    "mutta myös myos vai sekä seka jo vielä viela nyt sitten aina koska kanssa ilman mukaan kohti noin hyvin paljon vähän vahan " +
    "kysymys kysyn haluaisin voitteko voisitteko kertoa kerro mielestänne mielestanne teillä teilla meillä meilla hei kiitos"
  ).split(/\s+/));

  const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const words = (s) => String(s || "").toLowerCase().match(/[a-z0-9äöåé][a-z0-9äöåé\-]*/g) || [];

  function splitSentences(text) {
    return norm(text)
      .split(/(?<=[.!?])\s+(?=[A-ZÄÖÅ0-9"“(])/)
      .map((s) => s.trim())
      .filter((s) => {
        if (s.length < MIN_LEN || s.length > MAX_LEN) return false;
        if (!/[.!?]$/.test(s)) return false; // whole sentences only, not headings or labels
        const sym = (s.match(/[{}<>=\\|_#$;]/g) || []).length;
        if (sym > 2) return false; // code, wire dumps, tables of hex
        if (OFF_CHARACTER.test(s)) return false;
        if (/\s[,.;:]|\(\s*\)|,\s*,/.test(s)) return false; // holes left by stripped markup
        const letters = (s.match(/[A-Za-zÄÖÅäöå]/g) || []).length;
        return letters / s.length > 0.6;
      });
  }

  // Only the innermost text blocks, so a <li> holding a <p> is not counted twice.
  function sentencesFromDocument(doc, page) {
    doc.querySelectorAll("script, style, nav, header, footer, noscript, template, svg, pre, form").forEach((n) => n.remove());
    const out = [];
    doc.querySelectorAll(BLOCKS).forEach((el) => {
      if (el.querySelector(BLOCKS)) return;
      for (const s of splitSentences(el.textContent)) out.push({ text: s, page });
    });
    return out;
  }

  // String literals in a JS data file that read like prose (no template placeholders).
  function sentencesFromScript(src, page) {
    const out = [];
    const re = /"((?:[^"\\\n]|\\.){40,2000})"|'((?:[^'\\\n]|\\.){40,2000})'|`([^`$]{40,2000})`/g;
    let m;
    while ((m = re.exec(src))) {
      const lit = (m[1] ?? m[2] ?? m[3]).replace(/\\(["'`\\])/g, "$1").replace(/\\n/g, " ").replace(/<[^>]+>/g, " ");
      if (!/^[A-Z“"(]/.test(lit.trim())) continue;
      for (const s of splitSentences(lit)) out.push({ text: s, page });
    }
    return out;
  }

  let entries = [];
  let df = new Map(); // term -> number of sentences containing it
  let loading = null;

  function index(list) {
    const seen = new Set();
    entries = [];
    for (const e of list) {
      const key = e.text.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      entries.push({ ...e, terms: [...new Set(words(e.text).filter((w) => w.length >= 2 && !STOP.has(w)))] });
    }
    df = new Map();
    for (const e of entries) for (const t of e.terms) df.set(t, (df.get(t) || 0) + 1);
    return entries.length;
  }

  function load() {
    if (loading) return loading;
    loading = Promise.all(PAGES.map(async (page) => {
      try {
        const res = await fetch(`/${page}`, { cache: "no-cache" });
        if (!res.ok) return [];
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        return sentencesFromDocument(doc, page);
      } catch (_) {
        return [];
      }
    })).then(async (lists) => {
      const scripts = await Promise.all(SCRIPTS.map(async (file) => {
        try {
          const res = await fetch(`/${file}`, { cache: "no-cache" });
          return res.ok ? sentencesFromScript(await res.text(), SCRIPT_PAGE[file] || "index.html") : [];
        } catch (_) {
          return [];
        }
      }));
      return index(lists.flat().concat(scripts.flat()));
    });
    return loading;
  }

  // Question -> weighted English search terms (translated stems plus the raw words, which
  // catch loanwords such as API, XML, GSM, MUMPS, SAFe).
  function queryTerms(text) {
    const terms = new Map();
    const add = (t, w) => { if (t && !STOP.has(t)) terms.set(t, Math.max(terms.get(t) || 0, w)); };
    for (const w of words(text)) {
      if (STOP.has(w)) continue;
      // Longest matching stems only: "tietoturvasta" means security, not "tieto" (data).
      const stems = Object.keys(FI_EN).filter((stem) => w.startsWith(stem));
      const longest = stems.filter((a) => !stems.some((b) => b !== a && b.startsWith(a)));
      longest.forEach((stem) => FI_EN[stem].forEach((t) => add(t, 1)));
      if (w.length >= 3) add(w, longest.length ? 0.6 : 1);
    }
    return terms;
  }

  // Plural/past-tense folding only: "training" must not match "train" (Release Train).
  const stem = (w) => (w.length > 5 && /ies$/.test(w) ? w.slice(0, -3) + "y" : w.length > 4 && /(?<!s)s$/.test(w) ? w.slice(0, -1) : w.length > 5 && /ed$/.test(w) ? w.slice(0, -2) : w);
  const termMatches = (q, t) => q === t || stem(q) === stem(t) || (q.length >= 5 && t.startsWith(q));

  function score(entry, query) {
    let s = 0;
    let hits = 0;
    for (const [q, weight] of query) {
      const t = entry.terms.find((term) => termMatches(q, term));
      if (!t) continue;
      hits += 1;
      s += weight * Math.log(1 + entries.length / (df.get(t) || 1));
    }
    // Prefer sentences hitting several different terms; mild preference for mid-length lines.
    return hits ? s * (1 + 0.25 * (hits - 1)) * (entry.text.length > 70 ? 1 : 0.85) : 0;
  }

  function search(text, n = 10, { exclude = new Set() } = {}) {
    const query = queryTerms(text);
    if (!query.size) return [];
    return entries
      .filter((e) => !exclude.has(e.text))
      .map((e) => ({ text: e.text, page: e.page, score: score(e, query) }))
      .filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, n);
  }

  function random(n, { exclude = new Set(), page = null } = {}) {
    const pool = entries.filter((e) => !exclude.has(e.text) && (!page || e.page === page));
    const out = [];
    while (out.length < n && pool.length) out.push(pool.splice(Math.floor(Math.random() * pool.length), 1)[0]);
    return out.map((e) => ({ text: e.text, page: e.page, score: 0 }));
  }

  window.MystifierKB = {
    load, search, random, queryTerms, splitSentences,
    get size() { return entries.length; },
    _index: index, // tests
  };
})();

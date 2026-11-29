// API MYSTIFIER™ as a CEO client of the Observer press conference (protocol v1).
// Spec: qwen-avatar/docs/conference-protocol.md
//
//   http://localhost:8000/conference.html?observer=ws://192.168.10.238:8765/&company=API%20Mystifier%20Oy&ceo=apimystifier
//   Console: observerDebug.speak("Miksi hinnat nousevat?")
//            observerDebug.speak("Miksi hinnat nousevat?", { company: "JulliKulli Oy", mainPoint: "Hinnat nousevat inflaation takia." })
(() => {
  "use strict";

  const STORAGE_KEY = "mystifier.conference.v1";
  const DEFAULT_URL = "ws://192.168.10.238:8765/";
  const BACKOFF_MS = [1000, 2000, 3000, 5000];
  const SILENCE_LIMIT_MS = 30000;

  const $ = (id) => document.getElementById(id);
  const face = $("ceoFace");
  const mouthOpen = $("mouthOpen");

  // ---------------------------------------------------------------------------
  // Settings
  // ---------------------------------------------------------------------------
  const params = new URLSearchParams(location.search);
  const saved = (() => {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}"); } catch (_) { return {}; }
  })();
  const cfg = {
    url: params.get("observer") || saved.url || DEFAULT_URL,
    company: params.get("company") || saved.company || "API Mystifier Oy",
    ceo: params.get("ceo") ?? saved.ceo ?? "apimystifier",
    auto: Boolean(saved.auto),
  };
  $("confUrl").value = cfg.url;
  $("confCompany").value = cfg.company;
  $("confCeo").value = cfg.ceo;
  $("confCompanyLabel").textContent = cfg.company;
  const saveCfg = () => localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));

  // ---------------------------------------------------------------------------
  // UI helpers
  // ---------------------------------------------------------------------------
  function setState(state, text) {
    $("confState").dataset.state = state;
    $("confStateText").textContent = text;
  }
  function caption(text, who = "Moderaattori") {
    const el = $("confCaption");
    el.replaceChildren();
    const b = document.createElement("b");
    b.textContent = `${who}:`;
    el.append(b, document.createTextNode(` ${text}`));
  }
  function log(kind, who, text, extra = "") {
    const li = document.createElement("li");
    li.className = kind;
    const small = document.createElement("small");
    small.textContent = `${new Date().toLocaleTimeString("fi-FI")} · ${who}${extra ? ` · ${extra}` : ""}`;
    li.append(small, document.createTextNode(text));
    $("confLog").prepend(li);
    while ($("confLog").children.length > 60) $("confLog").lastElementChild.remove();
  }

  // ---------------------------------------------------------------------------
  // Face animation: blinking, mouth driven while speaking
  // ---------------------------------------------------------------------------
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let talking = false;
  let mouthTarget = 2;
  let mouthNow = 2;
  function blinkLoop() {
    face.classList.add("blink");
    setTimeout(() => face.classList.remove("blink"), 140);
    setTimeout(blinkLoop, 2500 + Math.random() * 3500);
  }
  if (!reduceMotion) setTimeout(blinkLoop, 1500);
  function mouthLoop(t) {
    if (talking) {
      // syllable-ish rhythm, nudged by word boundaries from the speech engine
      const wobble = (Math.sin(t / 70) + Math.sin(t / 113 + 1.3)) * 0.5;
      mouthTarget = Math.max(mouthTarget * 0.92, 4 + (wobble + 1) * 7);
    } else {
      mouthTarget = 2;
    }
    mouthNow += (mouthTarget - mouthNow) * 0.35;
    mouthOpen.setAttribute("ry", mouthNow.toFixed(2));
    requestAnimationFrame(mouthLoop);
  }
  requestAnimationFrame(mouthLoop);
  const setMood = (mood) => {
    face.classList.toggle("skeptical", mood === "skeptical");
    face.classList.toggle("thinking", mood === "thinking");
  };

  // ---------------------------------------------------------------------------
  // Answer generation: the API MYSTIFIER™ executive voice (Finnish, in character)
  // ---------------------------------------------------------------------------
  const TOPICS = [
    {
      keys: ["hinta", "hinna", "kallis", "maksa", "inflaatio", "kustann"],
      point: "Hinnat nousevat, koska aito yritystason kitka maksaa ja se kannattaa.",
      body: [
        "Jokaiseen kutsuumme sisältyy kaksitoista XML-nimiavaruutta, faksikuittaus ja varmuuskopio yhdeksänraitanauhalle, eikä sellainen laatu synny ilmaiseksi.",
        "Halpa REST-rajapinta näyttää edulliselta vain siihen asti, kun integraatio valmistuu viidessä minuutissa ja konsultit jäävät ilman laskutettavaa.",
        "Me hinnoittelemme rehellisesti: maksatte siitä, että mikään ei koskaan muutu ilman muutosneuvoston hyväksyntää.",
      ],
    },
    {
      keys: ["tekoäly", "tekoaly", "ai ", "kielimalli", "chatgpt", "automaatio"],
      point: "Tekoäly on tervetullut, kunhan se lähettää vastauksensa faksilla.",
      body: [
        "Olemme ottaneet tekoälyn käyttöön harkiten: se saa ehdottaa vastauksia, mutta jokainen ehdotus tulostetaan, allekirjoitetaan ja arkistoidaan mikrofilmille.",
        "Näin varmistamme, että mikään kone ei tee päätöksiä nopeammin kuin muutosneuvosto ehtii kokoontua.",
        "Asiakkaillemme tämä tarkoittaa ennustettavuutta, ja ennustettavuus on tekoälyn arvokkain ominaisuus.",
      ],
    },
    {
      keys: ["työ", "tyo", "irtisano", "henkilöstö", "rekry", "palkka"],
      point: "Monimutkaisuus luo työpaikkoja, ja me olemme Suomen suurin monimutkaisuuden työllistäjä.",
      body: [
        "Jokainen yksinkertainen rajapinta, jonka korvaamme, työllistää kolme arkkitehtia, kaksi kouluttajaa ja yhden faksioperaattorin.",
        "Meillä kukaan ei menetä työtään automaatiolle, koska automaatio vaatii aina uuden lomakkeen, ja lomake vaatii aina ihmisen.",
        "Uudelleensertifiointiohjelmamme pitää lisäksi koko alan osaamisen ajan tasalla, neljäkymmentäkahdeksan opintopistettä vuodessa.",
      ],
    },
    {
      keys: ["ilmasto", "ympärist", "ymparist", "päästö", "paasto", "energia", "kestäv", "kestav"],
      point: "Kestävin data on se, joka on jo tallennettu magneettinauhalle eikä liiku mihinkään.",
      body: [
        "Pilvipalvelut kuluttavat energiaa jatkuvasti, mutta nauha-arkisto Kouvolan bunkkerissa ei tarvitse virtaa kuin kerran vuodessa.",
        "Faksi on lisäksi luonnostaan kierrätettävä: lämpöpaperi haalistuu itsestään, joten tietosuoja ja kiertotalous toteutuvat samalla.",
        "Me emme siirrä dataa turhaan, koska jokainen siirto vaatii erillisen hyväksynnän.",
      ],
    },
    {
      keys: ["turva", "tietoturva", "hakkeri", "vuoto", "kyber", "salaus"],
      point: "Paras tietoturva on rajapinta, jota kukaan ei ymmärrä.",
      body: [
        "Hyökkääjä ei voi murtautua järjestelmään, jonka dokumentaatio on kuusiosaisessa mappisarjassa bunkkerissa.",
        "Käytämme kvanttiturvallista hilasalausta suojaamaan vuoden 1989 MD2-tiivisteitä, eli olemme varautuneet sekä menneisyyteen että tulevaisuuteen.",
        "Jokainen virhe palautetaan läpinäkymättömänä jäljitystunnisteena, joten edes me emme tiedä, mitä tapahtui.",
      ],
    },
  ];
  const DEFAULT_TOPIC = {
    point: "Vastaus on aina syvempi integraatio ja vähemmän yksinkertaisuutta.",
    body: [
      "Kysymys on erinomainen, ja juuri siksi se ansaitsee perusteellisen muutoshallintaprosessin.",
      "Meidän näkemyksemme on, että jokainen ongelma ratkeaa kerroksella lisää hallintoa, kahdellatoista nimiavaruudella ja selkeällä vastuuketjulla.",
      "Asiakkaamme eivät osta nopeutta, he ostavat varmuutta siitä, että mikään ei muutu ilman lomaketta kahdeksankymmentäkahdeksan B.",
    ],
  };
  const OPENERS = ["Kiitos kysymyksestä.", "Hyvä kysymys, ja vastaan siihen suoraan.", "Tämä on meille tärkeä asia."];
  const CLOSERS = [
    "Siksi asiakkaamme luottavat meihin jo vuodesta 1999.",
    "Ja tämä kaikki on saatavilla faksilla jo tänään.",
    "Muut puhuvat ketteryydestä, me toimitamme pysyvyyttä.",
  ];
  const pick = (arr, seed) => arr[Math.abs(seed) % arr.length];
  const hash = (s) => [...String(s)].reduce((h, c) => (h * 31 + c.charCodeAt(0)) | 0, 7);

  function topicFor(text) {
    const t = ` ${String(text || "").toLowerCase()} `;
    return TOPICS.find((tp) => tp.keys.some((k) => t.includes(k))) || DEFAULT_TOPIC;
  }

  // ---------------------------------------------------------------------------
  // Knowledge-base answers: real lines from this site, found by the question's keywords
  // (conference_kb.js). Quotes are in English, so they get an English voice; the frame
  // around them stays Finnish. Recently used lines are skipped so turns don't repeat.
  // ---------------------------------------------------------------------------
  const KB = window.MystifierKB || null;
  if (KB) KB.load().then((n) => console.log(`[conference] knowledge base: ${n} sentences`));
  const recentlyUsed = [];
  const USED_LIMIT = 60;
  const TARGET_CHARS = 360; // quotes only; ≈ 30–50 s with the Finnish frame
  const PAGE_FI = {
    "index.html": "etusivullamme", "services.html": "palvelukuvauksessamme", "support.html": "tukikeskuksemme ohjeissa",
    "coe.html": "Center of Excellence -ohjelmassamme", "trust.html": "Trust Centerissämme", "marketplace.html": "verkkokaupassamme",
    "legal.html": "sopimusehdoissamme", "dpia.html": "tietosuojan vaikutustenarvioinnissamme", "trainers.html": "kouluttajasivullamme",
    "consultant.html": "konsulttiemme ansioluetteloissa", "academy.html": "Middleware Academyssamme", "lms.html": "oppimisalustallamme",
    "blog.html": "blogissamme", "configure.html": "konfiguraattorissamme", "compliance.html": "vaatimustenmukaisuuskirjastossamme", "docs.html": "teknisessä dokumentaatiossamme",
  };
  const KB_OPENERS = [
    "Kiitos kysymyksestä. Vastaan suoraan omilla sanoillamme.",
    "Hyvä kysymys. Tähän meillä on kirjallinen kanta.",
    "Tämä on meille tärkeä asia, ja se on dokumentoitu.",
    "Kysymys on erinomainen, ja vastaus löytyy jo materiaaleistamme.",
    "Vastaan tähän mielelläni, sanasta sanaan.",
  ];
  const KB_LINKS = ["Lisäksi:", "Ja edelleen:", "Samassa yhteydessä todetaan:", "Tämän lisäksi:", "Ja mikä tärkeintä:"];
  const KB_REBUT = [
    "Se ei pidä paikkaansa, ja meillä on siitä dokumentaatio.",
    "Tuo on juuri sitä kevyttä ajattelua, jota me emme hyväksy.",
    "Arvostan kollegaa, mutta faktat ovat toisaalla.",
    "Kuulostaa hyvältä, mutta ei kestä muutosneuvoston tarkastelua.",
  ];

  function pickQuotes(text, seed) {
    const exclude = new Set(recentlyUsed);
    const hits = KB.search(text, 12, { exclude });
    // Take the best hit, then a mix of the next ones, preferring other pages for variety.
    const chosen = [];
    let chars = 0;
    const pool = hits.slice();
    while (pool.length && chars < TARGET_CHARS) {
      const pages = new Set(chosen.map((q) => q.page));
      const idx = chosen.length === 0 ? 0 : Math.max(0, pool.findIndex((q) => !pages.has(q.page)));
      const [q] = pool.splice(idx, 1);
      chosen.push(q);
      chars += q.text.length;
    }
    // Not enough matches: fill from the best hit's page, then anywhere.
    if (chars < TARGET_CHARS * 0.6) {
      const ex = new Set([...exclude, ...chosen.map((q) => q.text)]);
      const fill = KB.random(4, { exclude: ex, page: chosen[0]?.page || null }).concat(KB.random(4, { exclude: ex }));
      for (const q of fill) {
        if (chars >= TARGET_CHARS) break;
        if (chosen.some((c) => c.text === q.text)) continue;
        chosen.push(q);
        chars += q.text.length;
      }
    }
    for (const q of chosen) recentlyUsed.push(q.text);
    recentlyUsed.splice(0, Math.max(0, recentlyUsed.length - USED_LIMIT));
    return chosen;
  }

  function kbAnswer(m) {
    if (!KB || KB.size < 20) return null;
    const seed = hash(`${m.turnId}${m.question}${Date.now()}`);
    const target = m.respondingTo || m.previous;
    const rebuttal = m.role === "rebuttal" && target;
    const theirs = String(m.previous?.mainPoint || "").replace(/[.!?…]+$/, "");
    const searchText = rebuttal
      ? `${m.previous?.mainPoint || ""} ${m.previous?.spokenText || ""} ${m.question || ""}`
      : `${m.question || ""} ${m.utterance || ""}`;
    const quotes = pickQuotes(searchText, seed);
    if (!quotes.length) return null;

    const fi = (text) => ({ text, lang: "fi" });
    const en = (text) => ({ text, lang: "en" });
    const sentences = [];
    if (rebuttal) {
      const who = target.company || target.ceo || "Kollegani";
      sentences.push(fi(theirs ? `${who} väitti juuri, että ${theirs.charAt(0).toLowerCase()}${theirs.slice(1)}.` : `${who} esitti juuri näkemyksensä.`));
      sentences.push(fi(pick(KB_REBUT, seed)));
    } else {
      sentences.push(fi(pick(KB_OPENERS, seed)));
    }
    quotes.forEach((q, i) => {
      if (i === 0) sentences.push(fi(`Kuten ${PAGE_FI[q.page] || "sivustollamme"} lukee:`));
      else if (q.page !== quotes[i - 1].page) sentences.push(fi(`Ja ${PAGE_FI[q.page] || "toisaalla"}:`));
      else sentences.push(fi(pick(KB_LINKS, seed + i)));
      sentences.push(en(q.text));
    });
    sentences.push(fi(pick(CLOSERS, seed >> 3)));
    const main = quotes[0].text;
    const mainPoint = rebuttal ? `${target.company || target.ceo} on väärässä, koska: ${main}` : main;
    return { sentences, mainPoint };
  }

  function generateAnswer(m) {
    const fromKb = kbAnswer(m);
    if (fromKb) return fromKb;
    const seed = hash(`${m.turnId}${m.question}`);
    const topic = topicFor(`${m.question} ${m.utterance || ""}`);
    // Rebuttals answer ONLY the CEO who just spoke (respondingTo / previous); history is ignored.
    const target = m.respondingTo || m.previous;
    if (m.role === "rebuttal" && target) {
      const who = target.company || target.ceo || "Kollegani";
      const theirs = String(m.previous?.mainPoint || "").replace(/[.!?…]+$/, "");
      const mainPoint = `${who} on väärässä: ${topic.point.charAt(0).toLowerCase()}${topic.point.slice(1)}`.replace(/[.!?…]+$/, "");
      const sentences = [
        theirs
          ? `${who} väitti juuri, että ${theirs.charAt(0).toLowerCase()}${theirs.slice(1)}.`
          : `${who} esitti juuri näkemyksensä.`,
        "Se on juuri sitä kaksituhattaluvun REST-ajattelua, joka näyttää nopealta mutta jättää organisaation ilman hallintoa.",
        mainPoint + ".",
        ...topic.body.slice(0, 2),
        pick(CLOSERS, seed),
      ];
      return { sentences, mainPoint: mainPoint + "." };
    }
    const sentences = [pick(OPENERS, seed), topic.point, ...topic.body, pick(CLOSERS, seed >> 3)];
    return { sentences, mainPoint: topic.point };
  }

  // ---------------------------------------------------------------------------
  // Speech: browser fi-FI voice sentence by sentence; timed fallback without a voice
  // ---------------------------------------------------------------------------
  function voiceFor(lang) {
    const voices = window.speechSynthesis ? speechSynthesis.getVoices() : [];
    const re = new RegExp(`^${lang}`, "i");
    return voices.find((v) => re.test(v.lang) && /google|enhanced|premium/i.test(v.name)) || voices.find((v) => re.test(v.lang)) || null;
  }
  const finnishVoice = () => voiceFor("fi");
  if (window.speechSynthesis) speechSynthesis.onvoiceschanged = () => finnishVoice();

  let playback = null; // { cancelled, cancel() }
  let voiceBlocked = false;
  function setVoiceBlocked(on) {
    voiceBlocked = on;
    $("confVoice").hidden = !on;
  }
  // Any click or key press counts as the user activation Chrome needs for speech.
  const unblock = () => { if (voiceBlocked) setVoiceBlocked(false); };
  document.addEventListener("pointerdown", unblock);
  document.addEventListener("keydown", unblock);

  function speakSentences(sentences, { onStart, onSentence }) {
    let cancelled = false;
    const timers = [];
    const ctl = {
      cancel() {
        cancelled = true;
        timers.forEach(clearTimeout);
        if (window.speechSynthesis) speechSynthesis.cancel();
        talking = false;
      },
      get cancelled() { return cancelled; },
    };
    playback = ctl;
    const done = new Promise((resolve) => {
      let started = false;
      const startOnce = () => { if (!started) { started = true; onStart(); } };
      const next = (i) => {
        if (cancelled) return resolve(false);
        if (i >= sentences.length) { talking = false; return resolve(true); }
        const item = sentences[i];
        const s = typeof item === "string" ? item : item.text;
        // Finnish frame, English quotes from the site; fall back to the Finnish voice.
        const voice = (typeof item === "object" && item.lang && voiceFor(item.lang)) || finnishVoice();
        const est = Math.max(1200, (s.length / 13) * 1000);
        // Without a usable voice: animate the face for as long as the sentence would take.
        const timed = () => {
          startOnce();
          talking = true;
          onSentence(s);
          timers.push(setTimeout(() => next(i + 1), est));
        };
        if (!voice || voiceBlocked) return timed();
        const u = new SpeechSynthesisUtterance(s);
        u.voice = voice;
        u.lang = voice.lang;
        u.rate = 1.02;
        u.pitch = 0.9;
        let began = false;
        let settled = false;
        const settle = (fn) => { if (!settled) { settled = true; fn(); } };
        const fallback = () => settle(() => { try { speechSynthesis.cancel(); } catch (_) {} timed(); });
        u.onstart = () => { began = true; startOnce(); talking = true; onSentence(s); };
        u.onboundary = () => { mouthTarget = 16; };
        u.onend = () => (began ? settle(() => next(i + 1)) : fallback());
        u.onerror = (e) => {
          if (began) return settle(() => next(i + 1));
          // Chrome refuses speech until the user has clicked the page ("not-allowed").
          if (e && e.error === "not-allowed") setVoiceBlocked(true);
          fallback();
        };
        speechSynthesis.speak(u);
        // Engines that never start or never end: fall back / move on.
        timers.push(setTimeout(() => { if (!began) fallback(); }, 2500));
        timers.push(setTimeout(() => { if (began) settle(() => next(i + 1)); }, 4000 + est * 2));
      };
      next(0);
    });
    return { ctl, done };
  }

  // ---------------------------------------------------------------------------
  // Observer link: hello, welcome, ping/pong, reconnect 1–5 s, one socket only
  // ---------------------------------------------------------------------------
  let sock = null;
  let wanted = false;
  let attempt = 0;
  let retryTimer = null;
  let lastRx = 0;
  let me = null;
  let turn = null;

  function send(obj) {
    if (sock && sock.readyState === WebSocket.OPEN) sock.send(JSON.stringify(obj));
  }
  window.__confSend = (obj) => send(obj); // swapped by the debug hook

  function dropSocket() {
    if (!sock) return;
    const s = sock;
    sock = null;
    s.onopen = s.onmessage = s.onclose = s.onerror = null;
    try { s.close(1000); } catch (_) {}
  }

  function scheduleReconnect(why) {
    dropSocket();
    if (!wanted) return;
    clearTimeout(retryTimer);
    const delay = BACKOFF_MS[Math.min(attempt, BACKOFF_MS.length - 1)];
    attempt += 1;
    setState("connecting", `${why}: retrying in ${Math.round(delay / 1000)} s`);
    $("confAttempt").textContent = `RETRY #${attempt}`;
    retryTimer = setTimeout(openSocket, delay);
  }

  function openSocket() {
    if (!wanted) return;
    clearTimeout(retryTimer);
    dropSocket();
    setState("connecting", "Connecting…");
    let s;
    try {
      s = new WebSocket(cfg.url);
    } catch (err) {
      scheduleReconnect(`Bad address (${err.message})`);
      return;
    }
    sock = s;
    lastRx = Date.now();
    s.onopen = () => {
      if (sock !== s) return;
      const hello = { type: "hello", version: 1, company: cfg.company };
      if (cfg.ceo) hello.ceo = cfg.ceo;
      s.send(JSON.stringify(hello));
      setState("connecting", "Saying hello…");
    };
    s.onmessage = (e) => {
      if (sock !== s) return;
      lastRx = Date.now();
      let m;
      try { m = JSON.parse(e.data); } catch (_) { return; }
      handle(m);
    };
    s.onerror = () => { if (sock === s) scheduleReconnect("Connection error"); };
    s.onclose = (e) => { if (sock === s) scheduleReconnect(e.reason ? `Closed (${e.reason})` : `Closed (${e.code})`); };
  }

  // Dead-socket watchdog (sleep, Wi-Fi drop): nothing heard for 30 s means reconnect.
  setInterval(() => {
    if (!wanted || !sock) return;
    if (Date.now() - lastRx > SILENCE_LIMIT_MS) scheduleReconnect("Observer went silent");
    else if (sock.readyState === WebSocket.OPEN) send({ type: "ping" });
  }, 10000);

  function connect() {
    cfg.url = $("confUrl").value.trim() || DEFAULT_URL;
    cfg.company = $("confCompany").value.trim() || "API Mystifier Oy";
    cfg.ceo = $("confCeo").value.trim();
    $("confCompanyLabel").textContent = cfg.company;
    if (location.protocol === "https:" && cfg.url.startsWith("ws://")) {
      setState("off", "Blocked: open this page over http");
      $("confHint").textContent = "This page is served over https, and browsers refuse ws:// connections to a LAN address from https pages. Run the site locally over http (python3 -m http.server in web/) and open it from there.";
      return;
    }
    cfg.auto = true;
    saveCfg();
    wanted = true;
    attempt = 0;
    $("confConnect").textContent = "Disconnect";
    openSocket();
  }

  function disconnect() {
    abortTurn("disconnected by user", true);
    wanted = false;
    cfg.auto = false;
    saveCfg();
    clearTimeout(retryTimer);
    dropSocket();
    $("confConnect").textContent = "Connect";
    $("confAttempt").textContent = "IDLE";
    setState("off", "Not connected");
  }

  function handle(m) {
    switch (m.type) {
      case "welcome":
        attempt = 0;
        me = { ceo: m.ceo, company: m.company || cfg.company };
        $("confCompanyLabel").textContent = me.company;
        $("confAttempt").textContent = "ONLINE";
        setState("online", `Connected as ${me.company}`);
        break;
      case "ping":
        send({ type: "pong" });
        break;
      case "pong":
        break;
      case "moderator":
        caption(m.text);
        log("mod", "Moderaattori", m.text);
        break;
      case "speak":
        startTurn(m);
        break;
      case "cancel":
        if (turn && turn.id === m.turnId) {
          abortTurn("cancelled by Observer", false);
          log("mod", "Observer", "Vuoro peruttiin (aikakatkaisu).", m.turnId);
        }
        break;
      case "error":
        setState("off", `Observer: ${m.message || "error"}`);
        break;
      default:
        break;
    }
  }

  // ---------------------------------------------------------------------------
  // Turns: speak -> playbackStarted -> playbackFinished { spokenText, mainPoint }
  // ---------------------------------------------------------------------------
  async function startTurn(m) {
    if (turn) abortTurn("a new turn arrived", true);
    const t = { id: m.turnId, spoken: [], started: false };
    turn = t;
    $("confRole").textContent = m.role === "rebuttal" ? "REBUTTAL" : "ANSWER";
    $("confRequest").textContent = JSON.stringify(m, null, 2);
    if (m.moderatorLine) caption(m.moderatorLine);
    if (m.you?.company) {
      me = { ceo: m.you.ceo, company: m.you.company };
      $("confCompanyLabel").textContent = me.company;
    }
    const target = m.respondingTo || m.previous;
    setState("turn", m.role === "rebuttal" ? `Rebutting ${target?.company || target?.ceo || ""}` : "Answering");
    setMood("thinking");

    let answer;
    try {
      answer = generateAnswer(m);
    } catch (err) {
      return abortTurn(`answer generation failed: ${err.message}`, true);
    }
    // A short, human-looking pause before speaking.
    await new Promise((r) => setTimeout(r, 700));
    if (turn !== t) return;
    setMood(m.role === "rebuttal" ? "skeptical" : "");

    const { done } = speakSentences(answer.sentences, {
      onStart: () => {
        t.started = true;
        window.__confSend({ type: "playbackStarted", turnId: t.id });
      },
      onSentence: (s) => {
        if (turn !== t) return;
        t.spoken.push(s);
        caption(s, me?.company || cfg.company);
      },
    });
    const finished = await done;
    if (!finished || turn !== t) return;
    // Speech has really ended: let the last audio buffer drain before reporting.
    await new Promise((r) => setTimeout(r, 300));
    if (turn !== t) return;
    const spokenText = t.spoken.join(" ");
    window.__confSend({ type: "playbackFinished", turnId: t.id, spokenText, mainPoint: answer.mainPoint });
    log("me", me?.company || cfg.company, spokenText, `pääpointti: ${answer.mainPoint}`);
    turn = null;
    setMood("");
    if (wanted) setState("online", `Connected as ${me?.company || cfg.company}`);
  }

  function abortTurn(reason, notify) {
    const t = turn;
    if (!t) return;
    turn = null;
    if (playback) playback.cancel();
    talking = false;
    setMood("");
    if (notify) window.__confSend({ type: "error", turnId: t.id, message: reason });
    if (wanted && sock) setState("online", `Connected as ${me?.company || cfg.company}`);
  }

  // ---------------------------------------------------------------------------
  // Wiring
  // ---------------------------------------------------------------------------
  $("confForm").addEventListener("submit", (e) => {
    e.preventDefault();
    wanted ? disconnect() : connect();
  });
  $("confTest").addEventListener("click", () => {
    if (turn) return;
    const { done } = speakSentences(["Hyvää päivää. Tässä puhuu API Mystifierin toimitusjohtaja."], {
      onStart: () => {}, onSentence: (s) => caption(s, cfg.company),
    });
    done.then(() => { talking = false; });
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && wanted && !sock) openSocket();
  });
  window.addEventListener("online", () => { if (wanted && !sock) openSocket(); });

  window.observerDebug = {
    // Simulate an Observer speak locally; outgoing messages are logged, not sent.
    speak(question = "Miksi asiakkaan pitäisi valita juuri teidät?", previous = null) {
      return new Promise((resolve) => {
        const id = `debug-${Date.now()}`;
        const real = window.__confSend;
        window.__confSend = (obj) => {
          console.log("[observerDebug] ->", obj);
          if (obj.turnId !== id) { real(obj); return; }
          if (obj.type === "playbackFinished" || obj.type === "error") { window.__confSend = real; resolve(obj); }
        };
        handle({
          type: "speak", turnId: id, role: previous ? "rebuttal" : "answer", question, utterance: question,
          moderatorLine: previous ? `${cfg.company}, vastineesi.` : `Kysymys yleisöstä: ${question}`,
          previous: previous ? { ceo: "debug", company: previous.company || "Toinen Oy", spokenText: previous.spokenText || previous.mainPoint || "", mainPoint: previous.mainPoint || "" } : undefined,
          history: [],
        });
      });
    },
    moderator: (text) => handle({ type: "moderator", text }),
    message: (obj) => handle(obj),
    generate: (question, previous) => generateAnswer({ turnId: "x", role: previous ? "rebuttal" : "answer", question, previous }),
    get state() {
      return { wanted, attempt, socket: sock ? ["CONNECTING", "OPEN", "CLOSING", "CLOSED"][sock.readyState] : null, me, turn: turn && { ...turn } };
    },
    connect, disconnect,
  };

  if (params.get("observer") || cfg.auto) connect();
})();

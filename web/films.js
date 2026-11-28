(() => {
  const canvas = document.getElementById("filmCanvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");

  const FILMS = [
    {
      id: "crisis",
      title: "FILM 01: 3:14 AM — The Intern Who Used curl (00:24)",
      duration: 24,
      captions: [
        [0, 5, "03:14 UTC · GlobalBank Holdings · An intern integrates with REST/JSON in 4 minutes."],
        [5, 10, "ALERT: $14.2M FY26 Consulting Retainer Pipeline collapsing toward $0.00!"],
        [10, 16, "ENGAGING API MYSTIFIER™ CRUELTY LEVEL 5: EBCDIC-037 + 44-BLANK SUDOKU GATE..."],
        [16, 24, "CRISIS AVERTED: Onboarding restored to 11 fiscal months. SLA gleams at 100.00% HTTP 200 OK*."],
      ],
    },
    {
      id: "sputnik",
      title: "FILM 02: PS-1 — 20.005 MHz Over Kouvola NIP-16 (00:22)",
      duration: 22,
      captions: [
        [0, 5, "OKB-1 ORBITAL TELEMETRY · Acquiring Sputnik-1 dual carrier on 20.005 MHz & 40.002 MHz..."],
        [5, 11, "LOCK ACQUIRED: Yevpatoria NIP-16 receiving 0.3s pulse-width BEEP-BEEP-BEEP cadence."],
        [11, 17, "DECODING TELEM HEX + CRC-16-CCITT (0x1021)... Zero REST packets detected in low Earth orbit."],
        [17, 22, "FRAME CERTIFIED (W-450): PS1-NIP16|20.005MHz|...|END:OKB1 archived to 9-track tape."],
      ],
    },
    {
      id: "sapowl",
      title: "FILM 03: 1,063 Bytes Of Dignity — SAP R/3 & W3C OWL 2 (00:20)",
      duration: 20,
      captions: [
        [0, 5, "WALLDORF TO GENEVA · Why variable-length JSON webhooks lack industrial gravitas."],
        [5, 10, "PRINTING EXACT 524-BYTE EDI_DC40 & 1,063-BYTE EDI_DD40 SDATA ON GREENBAR FANFOLD..."],
        [10, 15, "VALIDATING TRUE WEB 3.0: xmlns:owl=\"http://www.w3.org/2002/07/owl#\" + <owl:Restriction>."],
        [15, 20, "ENTERPRISE PERFECTION: Configure your custom rack today with code CYBERMONDAY1999."],
      ],
    },
  ];

  let filmIdx = 0;
  let playing = false;
  let muted = false;
  let elapsed = 0;
  let lastTs = 0;
  let lastBeepBucket = -1;
  let audioCtx = null;

  function playTone(freq, dur, vol = 0.04) {
    if (muted) return;
    try {
      const AudioCtor = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtor) return;
      if (!audioCtx) audioCtx = new AudioCtor();
      if (audioCtx.state === "suspended") audioCtx.resume();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      gain.gain.value = vol;
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + dur);
    } catch {}
  }

  function currentCaption(film, t) {
    const row = film.captions.find(([a, b]) => t >= a && t <= b);
    return row ? row[2] : film.captions[film.captions.length - 1][2];
  }

  function drawFrame(t) {
    const film = FILMS[filmIdx];
    const W = canvas.width;
    const H = canvas.height;
    ctx.fillStyle = "#061124";
    ctx.fillRect(0, 0, W, H);

    // Subtle film grid
    ctx.strokeStyle = "rgba(148, 179, 224, 0.12)";
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 48) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    }
    for (let y = 0; y < H; y += 48) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    }

    if (film.id === "crisis") {
      // Boardroom Crisis Short Film
      const rescued = t >= 10;
      const revenue = rescued
        ? Math.min(14.2, 1.8 + ((t - 10) / 8) * 12.4)
        : Math.max(1.8, 14.2 - (t / 10) * 12.4);
      ctx.fillStyle = rescued ? "#10b981" : "#ef4444";
      ctx.font = "700 18px JetBrains Mono, monospace";
      ctx.fillText(rescued ? "STATUS: CRUELTY LEVEL 5 ENGAGED — REVENUE SAVED" : "ALERT: 4-MINUTE REST API DETECTED AT 03:14 UTC", 36, 56);

      ctx.fillStyle = "#f8fafc";
      ctx.font = "900 54px Archivo, sans-serif";
      ctx.fillText(`$${revenue.toFixed(1)}M CONSULTING PIPELINE`, 36, 134);

      // Animated revenue bar chart
      for (let i = 0; i < 14; i++) {
        const bx = 42 + i * 52;
        const wave = Math.sin(t * 2.5 + i * 0.6) * 16;
        const bh = Math.max(18, (revenue / 14.2) * 170 + wave);
        ctx.fillStyle = rescued ? "#f5c542" : "#dc2626";
        ctx.fillRect(bx, 345 - bh, 34, bh);
      }
      ctx.fillStyle = "#93c5fd";
      ctx.font = "600 15px JetBrains Mono, monospace";
      ctx.fillText(rescued ? "ONBOARDING TIME: 11 FISCAL MONTHS · HTTP 200 OK (100.00%)" : "INTERN COMMAND: curl https://api/items | jq . (CATASTROPHIC)", 36, 382);
    } else if (film.id === "sputnik") {
      // Sputnik-1 20.005 MHz Orbital Groundstation Cinema
      const cx = W * 0.5;
      const cy = H * 0.45;
      // Radar rings
      ctx.strokeStyle = "rgba(52, 211, 153, 0.35)";
      ctx.lineWidth = 1.5;
      [65, 115, 165].forEach((r) => {
        ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
      });
      // Radar sweep
      const ang = t * 1.4;
      ctx.strokeStyle = "#34d399";
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(ang) * 165, cy + Math.sin(ang) * 165);
      ctx.stroke();

      // Orbiting Sputnik-1 sphere + 4 whip antennas
      const sx = cx + Math.cos(t * 0.9) * 135;
      const sy = cy + Math.sin(t * 0.9) * 78;
      ctx.strokeStyle = "#fde07a";
      ctx.lineWidth = 2;
      for (let a = 0; a < 4; a++) {
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.lineTo(sx - 28 - a * 3, sy - 14 + a * 10);
        ctx.stroke();
      }
      ctx.fillStyle = "#f8fafc";
      ctx.beginPath(); ctx.arc(sx, sy, 11, 0, Math.PI * 2); ctx.fill();

      // 0.3s Pulse waveform at bottom
      ctx.strokeStyle = "#f5c542";
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      for (let x = 36; x < W - 36; x += 6) {
        const phase = ((x * 0.04 - t * 4) % 1 + 1) % 1;
        const amp = phase < 0.5 ? Math.sin(x * 0.45) * 18 : 0;
        const y = 372 + amp;
        if (x === 36) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      ctx.fillStyle = "#34d399";
      ctx.font = "700 16px JetBrains Mono, monospace";
      ctx.fillText("NIP-16 YEVPATORIA · RX 20.005 MHz / 40.002 MHz · BEEP 0.3s · CRC-16 OK", 36, 48);

      // Synthesize authentic 1000 Hz 0.3s Sputnik beep every 0.6s while playing!
      const bucket = Math.floor(t / 0.65);
      if (playing && bucket !== lastBeepBucket) {
        lastBeepBucket = bucket;
        playTone(1000, 0.22, 0.035);
      }
    } else {
      // SAP R/3 1,063-Byte Greenbar + W3C OWL 2 Short Film
      for (let row = 0; row < 9; row++) {
        const y = 44 + ((row * 38 + t * 24) % 320);
        ctx.fillStyle = row % 2 === 0 ? "rgba(74, 222, 128, 0.14)" : "rgba(255,255,255,0.03)";
        ctx.fillRect(36, y, W - 72, 26);
        ctx.fillStyle = "#86efac";
        ctx.font = "600 13px JetBrains Mono, monospace";
        const label = row === 0
          ? "EDI_DC40  800000000000000199946C 3022  ZMYST_ORDERS05                [EXACT 524 BYTES]"
          : `Z1MYST_FIELD                  800...00000${row}00000001SDATA_PADDED_TO_1000B [EXACT 1,063 BYTES]`;
        ctx.fillText(label, 48, y + 18);
      }
      // Rotating W3C OWL 2 badge
      ctx.fillStyle = "#0a1f44";
      ctx.fillRect(540, 290, 225, 86);
      ctx.strokeStyle = "#f5c542";
      ctx.lineWidth = 2;
      ctx.strokeRect(540, 290, 225, 86);
      ctx.fillStyle = "#fde07a";
      ctx.font = "700 14px JetBrains Mono, monospace";
      ctx.fillText("W3C WEB 3.0 OWL 2 DL", 560, 322);
      ctx.fillStyle = "#f8fafc";
      ctx.font = "600 12px JetBrains Mono, monospace";
      ctx.fillText("owl:Restriction VERIFIED", 560, 348);
    }

    // Cinema Letterbox Caption Bar
    ctx.fillStyle = "rgba(6, 13, 28, 0.92)";
    ctx.fillRect(0, H - 54, W, 54);
    ctx.fillStyle = "#fde07a";
    ctx.font = "700 14px Source Sans 3, sans-serif";
    ctx.fillText(currentCaption(film, t), 24, H - 22);

    // Progress bar
    const pct = Math.min(1, t / film.duration);
    ctx.fillStyle = "rgba(255,255,255,0.16)";
    ctx.fillRect(0, H - 58, W, 4);
    ctx.fillStyle = "#f5c542";
    ctx.fillRect(0, H - 58, W * pct, 4);

    const tc = document.getElementById("filmTimecode");
    if (tc) {
      const mm = String(Math.floor(t)).padStart(2, "0");
      const dd = String(film.duration).padStart(2, "0");
      tc.textContent = `00:${mm} / 00:${dd}`;
    }
  }

  function loop(ts) {
    if (!playing) return;
    if (!lastTs) lastTs = ts;
    const dt = (ts - lastTs) / 1000;
    lastTs = ts;
    elapsed += dt;
    const film = FILMS[filmIdx];
    if (elapsed >= film.duration) elapsed = 0;
    drawFrame(elapsed);
    requestAnimationFrame(loop);
  }

  function setPlay(next) {
    playing = next;
    lastTs = 0;
    const btn = document.getElementById("btnFilmPlay");
    if (btn) btn.textContent = playing ? "❚❚ Pause Film" : "▶ Play Short Film";
    if (playing) requestAnimationFrame(loop);
  }

  document.getElementById("btnFilmPlay")?.addEventListener("click", () => setPlay(!playing));
  document.getElementById("btnFilmMute")?.addEventListener("click", () => {
    muted = !muted;
    const b = document.getElementById("btnFilmMute");
    if (b) b.textContent = muted ? "Sound: Muted" : "Sound: On (Web Audio)";
  });

  document.querySelectorAll("[data-film-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      filmIdx = Number(btn.dataset.filmIdx) || 0;
      elapsed = 0;
      lastBeepBucket = -1;
      document.querySelectorAll("[data-film-idx]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const titleEl = document.getElementById("filmTitleDisplay");
      if (titleEl) titleEl.textContent = FILMS[filmIdx].title;
      drawFrame(0);
      setPlay(true);
    });
  });

  drawFrame(0);
})();

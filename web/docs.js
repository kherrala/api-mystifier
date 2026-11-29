/* docs.js: API MYSTIFIER Technical Reference Library (docs.html).
 * Progressive enhancement only: the page is complete without this script.
 * Provides section numbering, the generated table of contents, numbered cross-references,
 * client-side search, language tabs (remembered), copy buttons, deep links, an error-code filter,
 * the reading-time estimate and the local-only feedback widget.
 * No user input is ever interpreted as HTML or as a regular expression. */
(function () {
  "use strict";

  var root = document.getElementById("docs-content");
  if (!root) return;
  document.documentElement.classList.add("docs-js");

  // ---- storage (may be unavailable: private mode, blocked site data) ----------------------------
  var store = {
    get: function (k) {
      try { return window.localStorage.getItem(k); } catch (e) { return null; }
    },
    set: function (k, v) {
      try { window.localStorage.setItem(k, v); return true; } catch (e) { return false; }
    },
  };
  var KEY_LANG = "myst-docs-lang";
  var KEY_VOTE = "myst-docs-feedback";
  var KEY_FORMS = "myst-docs-form88b";

  function el(tag, attrs, text) {
    var n = document.createElement(tag);
    if (attrs) for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) n.setAttribute(k, attrs[k]);
    if (text != null) n.textContent = text;
    return n;
  }
  function headingOf(section) {
    for (var i = 0; i < section.children.length; i++) {
      var c = section.children[i];
      if (/^H[2-4]$/.test(c.tagName)) return c;
    }
    return null;
  }
  function plainTitle(h) {
    var t = "";
    h.childNodes.forEach(function (n) {
      if (n.nodeType === 3) t += n.textContent;
      else if (n.nodeType === 1 && !n.classList.contains("docs-num") && !n.classList.contains("docs-anchor") && !n.classList.contains("docs-badge")) t += n.textContent;
    });
    return t.replace(/\s+/g, " ").trim();
  }

  // ---- 1. numbering, deep links, table of contents ---------------------------------------------
  var sections = Array.prototype.slice.call(root.querySelectorAll(".docs-section[data-docs-level]"));
  var info = {}; // id -> { num, title, level, section }
  var order = [];
  var c1 = 0, appendix = 0, c2 = 0, c3 = 0, top = null;
  sections.forEach(function (s) {
    var level = Number(s.getAttribute("data-docs-level"));
    var h = headingOf(s);
    if (!h || !s.id) return;
    var num;
    if (level === 1) {
      c2 = 0; c3 = 0;
      if (s.hasAttribute("data-docs-appendix")) { appendix++; num = String.fromCharCode(64 + appendix); }
      else { c1++; num = String(c1); }
      top = num;
    } else if (level === 2) {
      c2++; c3 = 0; num = top + "." + c2;
    } else {
      c3++; num = top + "." + c2 + "." + c3;
    }
    var title = plainTitle(h);
    var label = (s.hasAttribute("data-docs-appendix") ? "Appendix " : "") + num;
    info[s.id] = { num: num, label: label, title: title, level: level, section: s, heading: h };
    order.push(s.id);
    h.insertBefore(el("span", { "class": "docs-num" }, s.hasAttribute("data-docs-appendix") ? "Appendix " + num + "." : num), h.firstChild);
    var a = el("a", { "class": "docs-anchor", href: "#" + s.id, "aria-label": "Link to section " + label + ", " + title }, "#");
    h.appendChild(a);
  });

  var toc = document.getElementById("docsToc");
  var tocLinks = {};
  if (toc) {
    var old = toc.querySelector(".docs-static-toc");
    var rootList = el("ol");
    var stack = [rootList];
    var lastLi = [];
    order.forEach(function (id) {
      var it = info[id];
      while (stack.length > it.level) { stack.pop(); }
      while (stack.length < it.level) {
        var parentLi = lastLi[stack.length - 1];
        var sub = el("ol");
        if (parentLi) parentLi.appendChild(sub); else stack[stack.length - 1].appendChild(sub);
        stack.push(sub);
      }
      var li = el("li");
      var link = el("a", { href: "#" + id });
      link.appendChild(el("span", { "class": "docs-toc-num" }, it.num));
      link.appendChild(el("span", null, it.title));
      li.appendChild(link);
      stack[stack.length - 1].appendChild(li);
      lastLi[it.level - 1] = li;
      tocLinks[id] = link;
    });
    if (old) old.replaceWith(rootList); else toc.appendChild(rootList);
  }

  // ---- 2. numbered cross-references -------------------------------------------------------------
  var xrefCount = 0;
  Array.prototype.forEach.call(root.querySelectorAll("a.docs-xref"), function (a) {
    xrefCount++;
    if (a.classList.contains("docs-errref")) return;
    var id = (a.getAttribute("href") || "").slice(1);
    var it = info[id];
    if (!it) return;
    a.insertBefore(el("span", { "class": "docs-xref-num" }, "§" + it.num + " "), a.firstChild);
  });

  // ---- 3. deployment origin placeholder ---------------------------------------------------------
  if (/^https?:$/.test(window.location.protocol)) {
    Array.prototype.forEach.call(document.querySelectorAll("[data-docs-origin]"), function (n) {
      n.textContent = window.location.origin;
    });
  }

  // ---- 4. reading time (absurd, but derived from the actual text) -------------------------------
  (function () {
    var text = root.textContent || "";
    var words = text.split(/\s+/).filter(Boolean).length;
    var keywords = (text.match(/\b(MUST|SHALL|SHOULD|MAY|REQUIRED|RECOMMENDED|OPTIONAL)(-[A-Z]+)*\b/g) || []).length;
    var codeBlocks = root.querySelectorAll("pre").length;
    var baseMin = words / 238;
    // Comprehension Overhead Factor (MYST-COF-1999): each cross-reference is followed, each
    // normative keyword re-read, each code sample executed twice (once successfully).
    var cof = 1 + xrefCount * 0.05 + keywords * 0.02 + codeBlocks * 0.04;
    var totalMin = Math.round(baseMin * cof);
    var h = Math.floor(totalMin / 60), m = totalMin % 60;
    var fmt = function (mins) {
      var hh = Math.floor(mins / 60), mm = Math.round(mins % 60);
      return (hh ? hh + " h " : "") + mm + " min";
    };
    var long = document.getElementById("docsReadingTime");
    if (long) {
      long.textContent = fmt(baseMin) + " at 238 words per minute (" + words.toLocaleString("en-US") +
        " words), or " + h + " h " + m + " min after applying the Comprehension Overhead Factor of " +
        cof.toFixed(1) + " (" + xrefCount + " cross-references, " + keywords + " normative keywords, " +
        codeBlocks + " code blocks), plus three business days for CAB review.";
    }
    var short = document.getElementById("docsReadingTimeShort");
    if (short) short.textContent = h + " H " + m + " MIN";
  })();

  // ---- 5. live region for announcements ---------------------------------------------------------
  var live = el("div", { "class": "docs-sr", role: "status", "aria-live": "polite" });
  document.body.appendChild(live);
  function announce(msg) {
    live.textContent = "";
    window.setTimeout(function () { live.textContent = msg; }, 30);
  }

  // ---- 6. language tabs ---------------------------------------------------------------------------
  var groups = [];
  var preferred = store.get(KEY_LANG);
  function selectInGroup(g, lang, focus) {
    var idx = -1;
    g.panels.forEach(function (p, i) { if (p.getAttribute("data-lang") === lang) idx = i; });
    if (idx < 0) return false;
    g.panels.forEach(function (p, i) {
      var on = i === idx;
      p.hidden = !on;
      g.tabs[i].setAttribute("aria-selected", on ? "true" : "false");
      g.tabs[i].tabIndex = on ? 0 : -1;
    });
    if (focus) g.tabs[idx].focus();
    return true;
  }
  function chooseLanguage(lang, originGroup) {
    store.set(KEY_LANG, lang);
    preferred = lang;
    var y = originGroup ? originGroup.box.getBoundingClientRect().top : 0;
    groups.forEach(function (g) { if (g !== originGroup) selectInGroup(g, lang, false); });
    if (originGroup) {
      // keep the clicked sample still while other samples above it change height
      var dy = originGroup.box.getBoundingClientRect().top - y;
      if (dy) window.scrollBy(0, dy);
    }
  }
  Array.prototype.forEach.call(root.querySelectorAll("[data-docs-tabs]"), function (box, gi) {
    var panels = Array.prototype.slice.call(box.querySelectorAll(":scope > .docs-code-panel"));
    if (panels.length < 2) return;
    var list = el("div", { role: "tablist", "class": "docs-tabs", "aria-label": "Code sample language" });
    var g = { box: box, panels: panels, tabs: [] };
    panels.forEach(function (p, i) {
      var pid = box.id + "-panel-" + i, tid = box.id + "-tab-" + i;
      p.id = pid;
      p.setAttribute("role", "tabpanel");
      p.setAttribute("aria-labelledby", tid);
      var t = el("button", { type: "button", role: "tab", id: tid, "aria-controls": pid, "class": "docs-tab" }, p.getAttribute("data-label") || p.getAttribute("data-lang"));
      t.addEventListener("click", function () {
        selectInGroup(g, p.getAttribute("data-lang"), false);
        chooseLanguage(p.getAttribute("data-lang"), g);
      });
      t.addEventListener("keydown", function (ev) {
        var n = g.tabs.length, j = i;
        if (ev.key === "ArrowRight") j = (i + 1) % n;
        else if (ev.key === "ArrowLeft") j = (i - 1 + n) % n;
        else if (ev.key === "Home") j = 0;
        else if (ev.key === "End") j = n - 1;
        else return;
        ev.preventDefault();
        var lang = g.panels[j].getAttribute("data-lang");
        selectInGroup(g, lang, true);
        chooseLanguage(lang, g);
      });
      g.tabs.push(t);
      list.appendChild(t);
    });
    box.insertBefore(list, box.firstChild);
    if (!(preferred && selectInGroup(g, preferred, false))) selectInGroup(g, panels[0].getAttribute("data-lang"), false);
    box.setAttribute("data-docs-ready", "");
    groups.push(g);
  });

  // ---- 7. copy buttons ------------------------------------------------------------------------------
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var ta = el("textarea", { readonly: "", "aria-hidden": "true" });
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      ta.remove();
      if (ok) resolve(); else reject(new Error("copy failed"));
    });
  }
  Array.prototype.forEach.call(root.querySelectorAll("pre.docs-pre"), function (pre) {
    var wrap = el("div", { "class": pre.classList.contains("docs-formula") ? "docs-pre-wrap docs-pre-wrap-light" : "docs-pre-wrap" });
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);
    var b = el("button", { type: "button", "class": "docs-copy", "aria-label": "Copy this block to the clipboard" }, "Copy");
    b.addEventListener("click", function () {
      var code = pre.querySelector("code") || pre;
      copyText(code.textContent).then(function () {
        b.textContent = "Copied";
        announce("Copied to clipboard. Form 88-B is not required for pasting.");
      }, function () {
        b.textContent = "Select manually";
        announce("Copy failed. Select the text manually.");
      });
      window.setTimeout(function () { b.textContent = "Copy"; }, 2000);
    });
    wrap.appendChild(b);
  });

  // ---- 8. search --------------------------------------------------------------------------------------
  var index = [];
  order.forEach(function (id) {
    var it = info[id];
    var clone = it.section.cloneNode(true);
    Array.prototype.forEach.call(clone.querySelectorAll(".docs-section, .docs-tabs, .docs-copy, h2, h3, h4"), function (n) { n.remove(); });
    index.push({
      href: "#" + id,
      title: it.label + "  " + it.title,
      hay: (it.title + " " + clone.textContent).replace(/\s+/g, " "),
      titleLow: it.title.toLowerCase(),
    });
  });
  var cat = window.DOCS_CATALOG || null;
  if (cat) {
    [["netlify", "err-", "N"], ["rust", "rerr-", "R"]].forEach(function (spec) {
      (cat[spec[0]] || []).forEach(function (e) {
        var id = e.code.charAt(0) === "W" ? "err-" + e.code : spec[1] + e.code;
        if (!document.getElementById(id)) return;
        index.push({
          href: "#" + id,
          title: e.code + " (Profile " + spec[2] + ")" + (e.title ? "  " + e.title : ""),
          hay: (e.code + " " + (e.subsystem || "") + " " + (e.title || "") + " " + e.text).replace(/\s+/g, " "),
          titleLow: e.code.toLowerCase(),
          code: e.code.toLowerCase(),
        });
      });
    });
  }
  index.forEach(function (r) { r.low = r.hay.toLowerCase(); });

  var searchBox = document.querySelector("[data-docs-search]");
  if (searchBox) searchBox.hidden = false;
  var input = document.getElementById("docsSearch");
  var results = document.getElementById("docsSearchResults");
  var status = document.getElementById("docsSearchStatus");

  function appendHighlighted(parent, text, terms) {
    var low = text.toLowerCase();
    var pos = 0;
    while (pos < text.length) {
      var best = -1, bestLen = 0;
      terms.forEach(function (t) {
        var i = low.indexOf(t, pos);
        if (i >= 0 && (best < 0 || i < best)) { best = i; bestLen = t.length; }
      });
      if (best < 0) { parent.appendChild(document.createTextNode(text.slice(pos))); break; }
      if (best > pos) parent.appendChild(document.createTextNode(text.slice(pos, best)));
      parent.appendChild(el("mark", { "class": "docs-hit" }, text.slice(best, best + bestLen)));
      pos = best + bestLen;
    }
  }
  function snippet(r, terms) {
    var i = r.low.indexOf(terms[0]);
    if (i < 0) i = 0;
    var start = Math.max(0, i - 50), end = Math.min(r.hay.length, i + 110);
    return (start > 0 ? "… " : "") + r.hay.slice(start, end).trim() + (end < r.hay.length ? " …" : "");
  }
  function runSearch() {
    var q = (input.value || "").toLowerCase().trim();
    while (results.firstChild) results.removeChild(results.firstChild);
    if (q.length < 2) { results.hidden = true; status.textContent = ""; return; }
    var terms = q.split(/\s+/).filter(Boolean);
    var hits = [];
    index.forEach(function (r) {
      for (var k = 0; k < terms.length; k++) if (r.low.indexOf(terms[k]) < 0) return;
      var score = 0;
      if (r.code && r.code === q) score += 100;
      terms.forEach(function (t) { if (r.titleLow.indexOf(t) >= 0) score += 10; });
      score -= r.low.indexOf(terms[0]) / 10000;
      hits.push({ r: r, score: score });
    });
    hits.sort(function (a, b) { return b.score - a.score; });
    var shown = hits.slice(0, 12);
    shown.forEach(function (h) {
      var li = el("li");
      var a = el("a", { href: h.r.href });
      var t = el("span", { "class": "docs-res-title" });
      appendHighlighted(t, h.r.title, terms);
      var s = el("span", { "class": "docs-res-snip" });
      appendHighlighted(s, snippet(h.r, terms), terms);
      a.appendChild(t);
      a.appendChild(s);
      a.addEventListener("click", function () { window.setTimeout(function () { flashTarget(h.r.href.slice(1)); }, 0); });
      li.appendChild(a);
      results.appendChild(li);
    });
    if (!shown.length) {
      results.appendChild(el("li", { "class": "docs-res-empty" }, "No matches. The Documentation Office regrets the omission and has opened Form 88-B on your behalf (locally)."));
    }
    results.hidden = false;
    status.textContent = hits.length === 0 ? "No results." : hits.length + " result" + (hits.length === 1 ? "" : "s") + (hits.length > shown.length ? ", showing " + shown.length : "") + ".";
  }
  if (input && results) {
    var timer = 0;
    input.addEventListener("input", function () { window.clearTimeout(timer); timer = window.setTimeout(runSearch, 120); });
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") { input.value = ""; runSearch(); }
      else if (ev.key === "ArrowDown" || ev.key === "Enter") {
        var first = results.querySelector("a");
        if (first) { ev.preventDefault(); if (ev.key === "Enter") first.click(); else first.focus(); }
      }
    });
    results.addEventListener("keydown", function (ev) {
      if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp" && ev.key !== "Escape") return;
      var links = Array.prototype.slice.call(results.querySelectorAll("a"));
      var i = links.indexOf(document.activeElement);
      ev.preventDefault();
      if (ev.key === "Escape") { input.focus(); return; }
      if (ev.key === "ArrowDown" && i < links.length - 1) links[i + 1].focus();
      else if (ev.key === "ArrowUp") { if (i > 0) links[i - 1].focus(); else input.focus(); }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      var a = document.activeElement;
      if (a && (a.tagName === "INPUT" || a.tagName === "TEXTAREA" || a.isContentEditable)) return;
      ev.preventDefault();
      input.focus();
    });
  }

  // ---- 9. error-code filter ---------------------------------------------------------------------------
  var tools = root.querySelector("[data-docs-errtools]");
  var filter = document.getElementById("docsErrFilter");
  var count = document.getElementById("docsErrCount");
  var applyFilter = function () {};
  if (tools && filter && root.querySelector("tr[data-docs-err]")) {
    tools.hidden = false;
    applyFilter = function () {
      var rows = Array.prototype.slice.call(root.querySelectorAll("tr[data-docs-err]"));
      var q = filter.value.toLowerCase().trim();
      var shown = 0;
      rows.forEach(function (r) {
        if (r._low == null) r._low = r.textContent.toLowerCase();
        var on = !q || r._low.indexOf(q) >= 0;
        r.hidden = !on;
        if (on) shown++;
      });
      count.textContent = q ? shown + " of " + rows.length + " entries" : rows.length + " entries";
    };
    filter.addEventListener("input", applyFilter);
    applyFilter();
  }

  // ---- 9b. live catalog augmentation ----------------------------------------------------------------
  // Codes added to the deployment's catalog after this revision was typeset are appended, verbatim,
  // from POST /cgi-bin/TraceOracle.asmx?op=ListCatalog. Static hosting without the function: no-op.
  (function () {
    if (!/^https?:$/.test(window.location.protocol) || !window.fetch || !window.DOMParser) return;
    var errBody = root.querySelector("#err-netlify tbody");
    var warnBody = root.querySelector("#err-warnings tbody");
    if (!errBody || !warnBody) return;
    window.fetch("/cgi-bin/TraceOracle.asmx?op=ListCatalog", { method: "POST" })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (xml) {
        if (!xml) return;
        var doc = new DOMParser().parseFromString(xml, "application/xml");
        if (doc.getElementsByTagName("parsererror").length) return;
        var ns = "urn:enterprise:mystifier:v1999";
        var entries = doc.getElementsByTagNameNS(ns, "Entry");
        var added = 0;
        Array.prototype.forEach.call(entries, function (e) {
          var code = e.getAttribute("code") || "";
          if (!/^[EW]-\d{1,5}$/.test(code) || document.getElementById("err-" + code)) return;
          var pick = function (name) { var n = e.getElementsByTagNameNS(ns, name)[0]; return n ? n.textContent : ""; };
          var title = pick("Title"), text = pick("ConfusingExplanation"), sub = e.getAttribute("subsystem") || "";
          var tr = el("tr", { id: "err-" + code, "data-docs-err": "", "data-prof": "N" });
          var th = el("th", { scope: "row" });
          th.appendChild(el("code", null, code));
          th.appendChild(document.createTextNode(" "));
          th.appendChild(el("span", { "class": "docs-badge docs-badge-live", title: "Present in the live catalog of this deployment; added after this revision was typeset" }, "LIVE"));
          tr.appendChild(th);
          if (code.charAt(0) === "W") {
            var prof = el("td"); prof.appendChild(el("span", { "class": "docs-prof docs-prof-N" }, "N"));
            tr.appendChild(prof);
            tr.appendChild(el("td", null, text));
            var none = el("td"); none.appendChild(el("em", null, "not emitted by Profile R"));
            tr.appendChild(none);
            warnBody.appendChild(tr);
          } else {
            var tdSub = el("td"); tdSub.appendChild(el("code", { "class": "docs-subsys" }, sub));
            tr.appendChild(tdSub);
            tr.appendChild(el("td", null, title));
            tr.appendChild(el("td", null, text));
            errBody.appendChild(tr);
          }
          var hay = (code + " " + sub + " " + title + " " + text).replace(/\s+/g, " ");
          index.push({ href: "#err-" + code, title: code + " (Profile N, live)" + (title ? "  " + title : ""), hay: hay, low: hay.toLowerCase(), titleLow: code.toLowerCase(), code: code.toLowerCase() });
          added++;
        });
        if (added) {
          applyFilter();
          announce(added + " catalog entries added from the live deployment.");
        }
      })
      .catch(function () { /* the Oracle is unavailable; the printed catalog stands */ });
  })();

  // ---- 10. targets: flash error rows, reveal filtered rows --------------------------------------------
  function flashTarget(id) {
    var t = id && document.getElementById(id);
    if (!t) return;
    if (t.tagName === "TR") {
      if (t.hidden && filter) { filter.value = ""; filter.dispatchEvent(new Event("input")); }
      t.classList.add("docs-flash");
      window.setTimeout(function () { t.classList.remove("docs-flash"); }, 2400);
    }
  }
  root.addEventListener("click", function (ev) {
    var a = ev.target.closest && ev.target.closest('a[href^="#"]');
    if (a) flashTarget(decodeURIComponent(a.getAttribute("href").slice(1)));
  });
  if (window.location.hash.length > 1) {
    var hid = decodeURIComponent(window.location.hash.slice(1));
    var target = document.getElementById(hid);
    if (target) {
      flashTarget(hid);
      // numbering changed heading heights; re-anchor after layout
      window.requestAnimationFrame(function () { target.scrollIntoView(); });
    }
  }

  // ---- 11. current-section highlighting in the TOC ----------------------------------------------------
  if ("IntersectionObserver" in window && toc) {
    var current = null;
    var visible = {};
    // observe headings, report by section id
    order.forEach(function (id) { info[id].heading.setAttribute("data-docs-for", id); });
    var io2 = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { visible[e.target.getAttribute("data-docs-for")] = e.isIntersecting; });
      var first = null;
      for (var i = 0; i < order.length; i++) if (visible[order[i]]) { first = order[i]; break; }
      if (!first || first === current) return;
      if (current && tocLinks[current]) tocLinks[current].removeAttribute("aria-current");
      current = first;
      if (tocLinks[current]) tocLinks[current].setAttribute("aria-current", "true");
    }, { rootMargin: "-90px 0px -55% 0px" });
    order.forEach(function (id) { io2.observe(info[id].heading); });
  }

  // ---- 12. feedback widget (local only) ---------------------------------------------------------------
  var fb = document.querySelector("[data-docs-feedback]");
  if (fb) {
    var fbStatus = document.getElementById("docsFeedbackStatus");
    var form = document.getElementById("docsForm88b");
    var votes = fb.querySelectorAll("[data-docs-vote]");
    var setPressed = function (v) {
      Array.prototype.forEach.call(votes, function (b) {
        if (b.getAttribute("data-docs-vote") !== "88b") b.setAttribute("aria-pressed", b.getAttribute("data-docs-vote") === v ? "true" : "false");
      });
    };
    var prior = null;
    try { prior = JSON.parse(store.get(KEY_VOTE) || "null"); } catch (e) { prior = null; }
    setPressed(prior && prior.vote);
    if (prior && prior.vote) fbStatus.textContent = "Previously recorded on this device: " + (prior.vote === "yes" ? "helpful." : "not helpful.");
    Array.prototype.forEach.call(votes, function (b) {
      b.addEventListener("click", function () {
        var v = b.getAttribute("data-docs-vote");
        if (v === "88b") {
          var open = form.hidden;
          form.hidden = !open;
          b.setAttribute("aria-expanded", open ? "true" : "false");
          if (open) document.getElementById("docsFormSection").focus();
          return;
        }
        var saved = store.set(KEY_VOTE, JSON.stringify({ vote: v, at: new Date().toISOString() }));
        setPressed(v);
        fbStatus.textContent = (v === "yes"
          ? "Thank you. Your satisfaction has been recorded in this browser and will be reported to no one."
          : "Thank you. Your dissatisfaction has been recorded in this browser. Consider filing Form 88-B.") +
          (saved ? "" : " (Local storage is unavailable, so it has also been forgotten.)");
      });
    });
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var list = [];
      try { list = JSON.parse(store.get(KEY_FORMS) || "[]"); } catch (e) { list = []; }
      if (!Array.isArray(list)) list = [];
      var entry = {
        section: String(form.elements.section.value || "").slice(0, 80),
        text: String(form.elements.text.value || "").slice(0, 2000),
        at: new Date().toISOString(),
      };
      list.push(entry);
      list = list.slice(-20);
      var saved = store.set(KEY_FORMS, JSON.stringify(list));
      var ref = "88-B/1999/" + String(list.length).padStart(6, "0");
      form.reset();
      form.hidden = true;
      fb.querySelector('[data-docs-vote="88b"]').setAttribute("aria-expanded", "false");
      fbStatus.textContent = saved
        ? "Form " + ref + " filed in the local tray of this browser. Expected response time: SHALL-EVENTUALLY."
        : "Form could not be filed: local storage is unavailable. Please fax it.";
    });
  }
})();

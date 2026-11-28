(() => {
  const list = window.MYSTIFIER_CONSULTANTS || [];
  if (list.length === 0) return;

  function resolveSlug() {
    const params = new URLSearchParams(window.location.search);
    const q = (params.get("id") || "").trim().toLowerCase();
    if (q) return q;
    const path = window.location.pathname.replace(/\/+$/, "");
    const m = path.match(/^\/consultants\/([a-z0-9-]+)$/i);
    if (m) return m[1].toLowerCase();
    return list[0].slug;
  }

  const slug = resolveSlug();
  const c = list.find((item) => item.slug === slug) || list[0];

  document.title = `${c.name} — Full Executive CV | API MYSTIFIER™`;
  document.getElementById("cvName").textContent = c.name;
  document.getElementById("cvRole").textContent = c.role;
  document.getElementById("cvQuote").textContent = `"${c.quote}"`;
  document.getElementById("cvSku").textContent = c.sku;
  document.getElementById("cvRate").textContent = `${c.rate} / DAY`;
  document.getElementById("cvLocation").textContent = c.location;
  document.getElementById("cvClearance").textContent = c.clearance;

  const photo = document.getElementById("cvPhoto");
  photo.src = c.photo;
  photo.alt = `${c.name} — ${c.role}`;

  document.getElementById("cvTier").textContent = c.tier;
  document.getElementById("cvCreds").textContent = c.creds;
  document.getElementById("cvRateNote").textContent = `${c.rate}/day ${c.rateNote}`;
  document.getElementById("cvSummary").textContent = c.summary;

  const bookUrl = `/marketplace.html?add=${encodeURIComponent(c.sku)}&promo=BLACKFRIDAY1999#order-form`;
  document.getElementById("cvBookBtn").href = bookUrl;
  document.getElementById("cvBookBtnSide").href = bookUrl;

  document.getElementById("cvSkills").innerHTML = c.skills
    .map((s) => `<span class="hw-spec-pill">${s}</span>`)
    .join("");

  document.getElementById("cvExperience").innerHTML = c.experience
    .map(
      (exp) => `<div class="cv-timeline-item">
        <div class="cv-timeline-head">
          <div>
            <h3>${exp.title}</h3>
            <div class="cv-org">${exp.org}</div>
          </div>
          <span class="cv-period">${exp.period}</span>
        </div>
        <ul>${exp.bullets.map((b) => `<li>${b}</li>`).join("")}</ul>
      </div>`
    )
    .join("");

  document.getElementById("cvEngagements").innerHTML = c.engagements
    .map(
      (e) => `<tr>
        <td><strong>${e.client}</strong></td>
        <td><code>${e.duration}</code></td>
        <td class="col-featured">${e.value}</td>
        <td>${e.outcome}</td>
      </tr>`
    )
    .join("");

  document.getElementById("cvEducation").innerHTML = c.education
    .map((ed) => `<li>${ed}</li>`)
    .join("");

  document.getElementById("cvPublications").innerHTML = c.publications
    .map((pub) => `<li><a href="${pub.href}">${pub.title} →</a></li>`)
    .join("");

  document.getElementById("cvOtherConsultants").innerHTML = list
    .filter((other) => other.slug !== c.slug)
    .map(
      (other) => `<a class="cv-switch-link" href="/consultants/${other.slug}">
        <img src="${other.photo}" width="64" height="48" alt="" aria-hidden="true" />
        <span>
          <strong>${other.name}</strong>
          <small>${other.rate}/day · View Full CV →</small>
        </span>
      </a>`
    )
    .join("");
})();

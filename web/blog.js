(() => {
  const posts = window.MYSTIFIER_BLOG_POSTS || [];
  let activeBlogCat = "all";
  let activePostId = "";

  const blogLeadSlot = document.getElementById("blogLeadSlot");
  const blogGrid = document.getElementById("blogGrid");
  const blogCountBar = document.getElementById("blogCountBar");
  const blogSearch = document.getElementById("blogSearch");
  const blogModal = document.getElementById("blogModal");
  const copyLinkBtn = document.getElementById("btnCopyPostLink");
  const closeModalBtn = document.getElementById("btnCloseBlogModal");

  function getDocCode(post) {
    const idx = posts.indexOf(post);
    return `WP-1999-${String(idx + 1).padStart(2, "0")}`;
  }

  function openBlogModal(post, updateHash = true) {
    activePostId = post.id;
    document.getElementById("blogModalTag").textContent = `${getDocCode(post)} · ${post.tag}`;
    document.getElementById("blogModalTitle").textContent = post.title;
    document.getElementById("blogModalMeta").textContent = `${post.author}  ·  ${post.date}  ·  ${post.readTime}`;
    document.getElementById("blogModalBody").innerHTML = post.body.map((p) => `<p>${p}</p>`).join("");
    document.getElementById("blogModalCodeTitle").textContent = post.codeTitle;
    document.getElementById("blogModalCode").textContent = post.code;
    blogModal.classList.add("open");
    if (closeModalBtn) closeModalBtn.focus();
    if (updateHash && window.history && window.history.replaceState) {
      window.history.replaceState(null, "", `#${post.id}`);
    }
  }

  function closeBlogModal() {
    blogModal.classList.remove("open");
    activePostId = "";
    if (window.location.hash && window.history && window.history.replaceState) {
      window.history.replaceState(null, "", window.location.pathname);
    }
  }

  function renderBlog(searchText = "") {
    const q = searchText.trim().toLowerCase();
    const filtered = posts.filter((p) => {
      const catOk = activeBlogCat === "all" || p.category === activeBlogCat;
      const qOk = !q || `${p.title} ${p.excerpt} ${p.author} ${p.tag} ${p.code}`.toLowerCase().includes(q);
      return catOk && qOk;
    });

    if (blogCountBar) {
      blogCountBar.textContent = `Showing ${filtered.length} of ${posts.length} publications`;
    }

    if (blogLeadSlot) blogLeadSlot.innerHTML = "";
    blogGrid.innerHTML = "";

    if (filtered.length === 0) {
      blogGrid.innerHTML = `
        <div class="cart-empty" style="grid-column:1 / -1">
          <div>No articles matched "<strong>${searchText.replace(/</g, "&lt;")}</strong>". Try one of these popular topics:</div>
          <div class="suggestion-chips">
            <button type="button" class="mini-btn sug-chip" data-q="Quantum">Quantum TLS</button>
            <button type="button" class="mini-btn sug-chip" data-q="APL">APL Middleware</button>
            <button type="button" class="mini-btn sug-chip" data-q="MD2">1989 MD2</button>
            <button type="button" class="mini-btn sug-chip" data-q="EBCDIC">EBCDIC-037</button>
            <button type="button" class="mini-btn sug-chip" data-q="Sudoku">9x9 Sudoku</button>
            <button type="button" class="mini-btn sug-chip" data-q="">Show All 22</button>
          </div>
        </div>
      `;
      blogGrid.querySelectorAll(".sug-chip").forEach((chip) => {
        chip.addEventListener("click", () => {
          blogSearch.value = chip.dataset.q;
          renderBlog(blogSearch.value);
        });
      });
      return;
    }

    // Feature the lead article in a full-width editorial hero card when viewing unfiltered list
    let gridPosts = filtered;
    if (blogLeadSlot && !q && activeBlogCat === "all" && filtered.length > 3) {
      const lead = filtered[0];
      gridPosts = filtered.slice(1);
      const leadEl = document.createElement("article");
      leadEl.className = "blog-lead";
      leadEl.tabIndex = 0;
      leadEl.setAttribute("role", "button");
      leadEl.innerHTML = `
        <div>
          <div class="blog-meta" style="justify-content:flex-start;gap:12px">
            <span class="blog-tag">${getDocCode(lead)} · ${lead.tag}</span>
            <span>${lead.date} · ${lead.readTime}</span>
          </div>
          <h2>${lead.title}</h2>
          <p>${lead.excerpt}</p>
          <div class="blog-author" style="border-top:none;padding-top:0">${lead.author} →</div>
        </div>
        <pre class="blog-lead-code"><code></code></pre>
      `;
      leadEl.querySelector("code").textContent = lead.code;
      leadEl.addEventListener("click", () => openBlogModal(lead));
      leadEl.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openBlogModal(lead);
        }
      });
      blogLeadSlot.appendChild(leadEl);
    }

    gridPosts.forEach((p) => {
      const card = document.createElement("article");
      card.className = "blog-card";
      card.tabIndex = 0;
      card.setAttribute("role", "button");
      card.innerHTML = `
        <div class="blog-meta"><span class="blog-tag">${getDocCode(p)} · ${p.tag}</span><span>${p.readTime}</span></div>
        <h3>${p.title}</h3>
        <p>${p.excerpt}</p>
        <div class="blog-author">${p.author} →</div>
      `;
      card.addEventListener("click", () => openBlogModal(p));
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openBlogModal(p);
        }
      });
      blogGrid.appendChild(card);
    });
  }

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      activeBlogCat = btn.dataset.cat;
      renderBlog(blogSearch.value);
    });
  });

  blogSearch.addEventListener("input", (e) => renderBlog(e.target.value));
  closeModalBtn.addEventListener("click", closeBlogModal);
  blogModal.addEventListener("click", (e) => {
    if (e.target === blogModal) closeBlogModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && blogModal.classList.contains("open")) closeBlogModal();
  });

  if (copyLinkBtn) {
    copyLinkBtn.addEventListener("click", async () => {
      const url = `${window.location.origin}${window.location.pathname}#${activePostId}`;
      try {
        await navigator.clipboard.writeText(url);
        copyLinkBtn.textContent = "Copied";
      } catch {
        copyLinkBtn.textContent = "URL Updated";
      }
      setTimeout(() => {
        copyLinkBtn.textContent = "Copy Link";
      }, 1400);
    });
  }

  renderBlog();

  // Support deep links like /blog.html#quantum-safe-md2-manifesto
  function openFromHash() {
    const hashId = decodeURIComponent((window.location.hash || "").replace(/^#/, ""));
    if (!hashId) return;
    const match = posts.find((p) => p.id === hashId);
    if (match) openBlogModal(match, false);
  }
  window.addEventListener("hashchange", openFromHash);
  openFromHash();

  const crtBtn = document.getElementById("btnToggleCrt");
  if (crtBtn) {
    crtBtn.addEventListener("click", () => {
      document.body.classList.toggle("high-contrast-print");
    });
  }
})();

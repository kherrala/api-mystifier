(() => {
  const posts = window.MYSTIFIER_BLOG_POSTS || [];
  let activeBlogCat = "all";
  let activePostId = "";

  const blogGrid = document.getElementById("blogGrid");
  const blogCountBar = document.getElementById("blogCountBar");
  const blogSearch = document.getElementById("blogSearch");
  const blogModal = document.getElementById("blogModal");
  const copyLinkBtn = document.getElementById("btnCopyPostLink");

  function openBlogModal(post, updateHash = true) {
    activePostId = post.id;
    document.getElementById("blogModalTag").textContent = post.tag;
    document.getElementById("blogModalTitle").textContent = post.title;
    document.getElementById("blogModalMeta").textContent = `${post.author}  •  ${post.date}  •  ${post.readTime}`;
    document.getElementById("blogModalBody").innerHTML = post.body.map((p) => `<p>${p}</p>`).join("");
    document.getElementById("blogModalCodeTitle").textContent = post.codeTitle;
    document.getElementById("blogModalCode").textContent = post.code;
    blogModal.classList.add("open");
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
      blogCountBar.textContent = `Showing ${filtered.length} of ${posts.length} articles`;
    }

    blogGrid.innerHTML = "";
    if (filtered.length === 0) {
      blogGrid.innerHTML = `<div class="cart-empty" style="grid-column:1 / -1">No articles matched your filter. Try searching for Quantum, APL, MD2, EBCDIC, or Sudoku.</div>`;
      return;
    }

    filtered.forEach((p) => {
      const card = document.createElement("article");
      card.className = "blog-card";
      card.tabIndex = 0;
      card.innerHTML = `
        <div class="blog-meta"><span class="blog-tag">${p.tag}</span><span>${p.date} · ${p.readTime}</span></div>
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
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeBlogCat = btn.dataset.cat;
      renderBlog(blogSearch.value);
    });
  });

  blogSearch.addEventListener("input", (e) => renderBlog(e.target.value));
  document.getElementById("btnCloseBlogModal").addEventListener("click", closeBlogModal);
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
        copyLinkBtn.textContent = "✓ COPIED";
      } catch {
        copyLinkBtn.textContent = "URL IN BAR";
      }
      setTimeout(() => {
        copyLinkBtn.textContent = "🔗 COPY LINK";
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
      document.body.classList.toggle("crt-on");
    });
  }
})();

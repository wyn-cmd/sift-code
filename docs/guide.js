(() => {
  const sidebar = document.querySelector(".guide-sidebar");
  const backdrop = document.querySelector(".guide-sidebar-backdrop");
  const menuBtn = document.querySelector(".guide-menu-btn");

  function setSidebar(open) {
    if (!sidebar) return;
    sidebar.classList.toggle("open", open);
    if (backdrop) backdrop.classList.toggle("open", open);
    if (menuBtn) menuBtn.setAttribute("aria-expanded", String(open));
  }

  if (menuBtn) menuBtn.addEventListener("click", () => setSidebar(!sidebar.classList.contains("open")));
  if (backdrop) backdrop.addEventListener("click", () => setSidebar(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") setSidebar(false);
  });

  const shell = document.querySelector(".guide-shell");
  const main = document.querySelector(".guide-main");
  if (shell && main) {
    const zh = document.documentElement.lang.startsWith("zh");
    const labels = {
      nav: zh ? ["隐藏目录", "显示目录"] : ["Hide menu", "Show menu"],
      toc: zh ? ["隐藏本页大纲", "显示本页大纲"] : ["Hide outline", "Show outline"],
    };
    const tools = document.createElement("div");
    tools.className = "guide-tools";
    const store = (key, value) => {
      try {
        if (value === undefined) return localStorage.getItem("sift-guide-" + key) === "1";
        localStorage.setItem("sift-guide-" + key, value ? "1" : "0");
      } catch {
        return false;
      }
    };
    const make = (key, panel, className) => {
      if (!document.querySelector(panel)) return;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = key + "-toggle";
      const apply = (collapsed) => {
        shell.classList.toggle(key + "-collapsed", collapsed);
        btn.setAttribute("aria-expanded", String(!collapsed));
        btn.textContent = labels[key][collapsed ? 1 : 0];
      };
      apply(store(key));
      btn.addEventListener("click", () => {
        const collapsed = !shell.classList.contains(key + "-collapsed");
        apply(collapsed);
        store(key, collapsed);
      });
      tools.appendChild(btn);
    };
    make("nav", ".guide-sidebar");
    make("toc", ".guide-toc");
    if (tools.children.length) main.insertBefore(tools, main.firstChild);

    document.querySelectorAll(".guide-sidebar .guide-nav-group").forEach((group) => {
      if (!group.querySelector('a[href*="articles/"]')) return;
      const heading = group.querySelector("h4");
      const list = group.querySelector("ul");
      if (!heading || !list) return;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "guide-nav-toggle";
      btn.textContent = heading.textContent;
      const apply = (collapsed) => {
        group.classList.toggle("is-collapsed", collapsed);
        btn.setAttribute("aria-expanded", String(!collapsed));
      };
      apply(store("lab-articles"));
      btn.addEventListener("click", () => {
        const collapsed = !group.classList.contains("is-collapsed");
        apply(collapsed);
        store("lab-articles", collapsed);
      });
      heading.textContent = "";
      heading.appendChild(btn);
    });
  }

  document.querySelectorAll(".lang-switch a").forEach((a) => {
    a.addEventListener("click", () => {
      if (location.hash && !a.getAttribute("href").includes("#")) {
        a.setAttribute("href", a.getAttribute("href") + location.hash);
      }
    });
  });

  const copyLabel = document.documentElement.lang.startsWith("zh") ? ["复制", "已复制"] : ["Copy", "Copied"];
  document.querySelectorAll(".code-block").forEach((block) => {
    const btn = block.querySelector(".code-copy");
    const pre = block.querySelector("pre");
    if (!btn || !pre) return;
    btn.textContent = copyLabel[0];
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(pre.innerText.replace(/\n$/, ""));
        btn.textContent = copyLabel[1];
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = copyLabel[0];
          btn.classList.remove("copied");
        }, 1600);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(pre);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
    });
  });

  const tocLinks = Array.from(document.querySelectorAll(".guide-toc a"));
  const targets = tocLinks
    .map((a) => document.getElementById(decodeURIComponent(a.getAttribute("href").slice(1))))
    .filter(Boolean);
  if (targets.length && "IntersectionObserver" in window) {
    const visible = new Set();
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) visible.add(entry.target.id);
          else visible.delete(entry.target.id);
        });
        const current = targets.find((t) => visible.has(t.id));
        if (!current) return;
        tocLinks.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === "#" + current.id));
      },
      { rootMargin: "-80px 0px -65% 0px" }
    );
    targets.forEach((t) => observer.observe(t));
  }

  const input = document.getElementById("guide-search-input");
  const results = document.getElementById("guide-search-results");
  const index = window.SIFT_SEARCH || [];
  const base = document.body.dataset.guideRoot || "";
  const emptyText = document.documentElement.lang.startsWith("zh") ? "没有匹配的结果" : "No matches";
  let active = -1;

  function score(entry, terms) {
    const title = entry.t.toLowerCase();
    const head = (entry.h || "").toLowerCase();
    const body = entry.x.toLowerCase();
    let total = 0;
    for (const term of terms) {
      let s = 0;
      if (head.includes(term)) s += 6;
      if (title.includes(term)) s += 4;
      if (body.includes(term)) s += 1;
      if (!s) return 0;
      total += s;
    }
    return total;
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  }

  function render(query) {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
    active = -1;
    if (!terms.length) {
      results.classList.remove("open");
      results.innerHTML = "";
      return;
    }
    const hits = index
      .map((entry) => ({ entry, s: score(entry, terms) }))
      .filter((h) => h.s > 0)
      .sort((a, b) => b.s - a.s)
      .slice(0, 12);
    results.innerHTML = hits.length
      ? hits
          .map(({ entry }) => {
            const label = entry.h ? entry.h : entry.t;
            const where = entry.h ? entry.t : "";
            return '<a href="' + base + entry.u + '"><strong>' + escapeHtml(label) + "</strong>" + (where ? "<span>" + escapeHtml(where) + "</span>" : "") + "</a>";
          })
          .join("")
      : '<div class="guide-search-empty">' + emptyText + "</div>";
    results.classList.add("open");
  }

  if (input && results) {
    input.addEventListener("input", () => render(input.value));
    input.addEventListener("focus", () => input.value && render(input.value));
    input.addEventListener("keydown", (e) => {
      const links = Array.from(results.querySelectorAll("a"));
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (!links.length) return;
        active = (active + (e.key === "ArrowDown" ? 1 : -1) + links.length) % links.length;
        links.forEach((l, i) => l.classList.toggle("active", i === active));
        links[active].scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter") {
        const target = links[active >= 0 ? active : 0];
        if (target) location.href = target.href;
      } else if (e.key === "Escape") {
        results.classList.remove("open");
        input.blur();
      }
    });
    document.addEventListener("click", (e) => {
      if (!e.target.closest(".guide-search")) results.classList.remove("open");
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && document.activeElement !== input && !/input|textarea/i.test(document.activeElement.tagName)) {
        e.preventDefault();
        input.focus();
      }
    });
  }
})();

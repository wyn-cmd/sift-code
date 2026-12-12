(() => {
  function randBetween(a, b) {
    return a + Math.random() * (b - a);
  }

  function mountAmbientField() {
    if (!document.body || document.querySelector(".ambient-field")) return;
    const field = document.createElement("div");
    field.className = "ambient-field";
    field.setAttribute("aria-hidden", "true");
    for (let i = 0; i < 4; i++) {
      const c = document.createElement("span");
      c.className = "ambient-circle";
      c.style.setProperty("--tone", "var(--tone-" + ((i % 3) + 1) + ")");
      c.style.setProperty("--a", Math.round(randBetween(24, 34)) + "%");
      c.style.setProperty("--s", randBetween(38, 56).toFixed(1) + "vmax");
      for (let k = 0; k < 4; k++) {
        c.style.setProperty("--x" + k, randBetween(0, 100).toFixed(1) + "vw");
        c.style.setProperty("--y" + k, randBetween(0, 100).toFixed(1) + "vh");
      }
      const pace = randBetween(18, 28);
      const start = Math.random();
      c.style.setProperty("--cd", pace.toFixed(1) + "s");
      c.style.setProperty("--cs", (-start * pace).toFixed(1) + "s");
      field.appendChild(c);
    }
    document.body.prepend(field);
  }

  mountAmbientField();

  const heroInstallCommands = {
    unix: "curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash",
    windows: "irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1 | iex"
  };

  const demos = {
    "sec-triage": {
      posture: "READ-ONLY",
      amber: false,
      meta: "Egress redaction: AUTO (2 redacted) · Prefix cache: WARM",
      html: [
        '<span class="t-line"><span class="t-prompt">$</span> <span class="t-cmd">sift-code --agent-composition builtin:sec-triage</span></span>',
        '<span class="t-line t-dim">composition: builtin:sec-triage · file-mutation tools excluded</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line"><span class="t-prompt">&gt;</span> /sec-audit auth/ &amp; deploy/</span>',
        '<span class="t-line"><span class="t-tool">● secret_scan</span> path="deploy/" <span class="t-dim">(native Go)</span></span>',
        '<span class="t-line">  finding: deploy/env.prod:14 token=<span class="t-redact">[REDACTED:API_KEY:1]</span></span>',
        '<span class="t-line"><span class="t-tool">● semgrep_scan</span> path="auth/" rules="p/owasp-top-ten" <span class="t-dim">(sandboxed)</span></span>',
        '<span class="t-line">  finding: auth/jwt.go:88 [High] unchecked signature algorithm</span>',
        '<span class="t-line"><span class="t-tool">● trivy_scan</span> mode="misconfig" offline=true <span class="t-dim">(sandboxed)</span></span>',
        '<span class="t-line">  finding: deploy/Dockerfile:12 [Medium] container runs as root</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line t-ok">✓ 3 structured findings (1 Critical, 1 High, 1 Medium) · 0 files modified</span>'
      ].join("")
    },
    "net-diag": {
      posture: "READ-ONLY",
      amber: false,
      meta: "Egress redaction: AUTO · Batfish loopback · Prefix cache: WARM",
      html: [
        '<span class="t-line"><span class="t-prompt">$</span> <span class="t-cmd">sift-code --agent-composition builtin:net-diag</span></span>',
        '<span class="t-line t-dim">composition: builtin:net-diag · read-only network diagnostics</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line"><span class="t-prompt">&gt;</span> /net-review compare proposed/ vs current/ BGP &amp; ACLs</span>',
        '<span class="t-line"><span class="t-tool">● net_config_lint</span> path="proposed/edge-01.cfg" <span class="t-dim">(native Go)</span></span>',
        '<span class="t-line">  ok: syntax clean · 1 shadowed ACL entry at line 142</span>',
        '<span class="t-line"><span class="t-tool">● batfish_query</span> question="differentialReachability" before="current/"</span>',
        '<span class="t-line">  diff: 10.42.0.0/24 -&gt; 10.90.10.5:443 changes PERMIT -&gt; DENY</span>',
        '<span class="t-line"><span class="t-tool">● pcap_inspect</span> path="captures/edge-drop.pcapng" <span class="t-dim">(pure Go)</span></span>',
        '<span class="t-line">  flows: 184 · TCP RST spike on 10.90.10.5:443 (42 packets)</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line t-ok">✓ Lockout risk flagged before deployment · cite edge-01.cfg:142</span>'
      ].join("")
    },
    "sec-active": {
      posture: "APPROVAL-GATED",
      amber: true,
      meta: "Scope enforced · Egress proxy active · YOLO bypassed=NO",
      html: [
        '<span class="t-line"><span class="t-prompt">$</span> <span class="t-cmd">sift-code --agent-composition builtin:sec-active</span></span>',
        '<span class="t-line t-dim">composition: builtin:sec-active · user scope: [*.staging.example.internal]</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line"><span class="t-prompt">&gt;</span> /web-scan https://api.staging.example.internal</span>',
        '<span class="t-line"><span class="t-tool">● nuclei_scan</span> profile="quick" rate_limit=50 <span class="t-dim">(egress proxy)</span></span>',
        '<span class="t-box"><span class="t-warn">GATE</span> Target matched user scope · loopback &amp; metadata IPs blocked<br><span class="t-dim">excluded tags: dos, fuzz, bruteforce, intrusive · interactsh: off</span></span>',
        '<span class="t-line">  [Medium] exposed-metrics-endpoint https://api.staging.example.internal/metrics</span>',
        '<span class="t-line">  [Info]   tls-cipher-suite-audit   TLSv1.3</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line t-ok">✓ Deduplicated report ready · full JSONL saved to .sift/scans/</span>'
      ].join("")
    },
    "net-change": {
      posture: "APPROVAL-GATED",
      amber: true,
      meta: "Diff-first NAPALM · revert_in=10m · Human approval required",
      html: [
        '<span class="t-line"><span class="t-prompt">$</span> <span class="t-cmd">sift-code --agent-composition builtin:net-change</span></span>',
        '<span class="t-line t-dim">composition: builtin:net-change · Nornir + NAPALM diff gate</span>',
        '<span class="t-line">&nbsp;</span>',
        '<span class="t-line"><span class="t-prompt">&gt;</span> add NTP server 10.0.0.12 to leaf-01 with commit-confirm</span>',
        '<span class="t-line"><span class="t-tool">● nornir_get</span> target="leaf-01" getters=["facts","ntp_servers"]</span>',
        '<span class="t-line"><span class="t-tool">● nornir_change</span> target="leaf-01" mode="merge" revert_in="10m"</span>',
        '<span class="t-box"><span class="t-warn">APPROVAL REQUIRED</span> leaf-01 candidate diff:<br>+ ntp server 10.0.0.12 prefer<br><span class="t-dim">[Approve commit]  [Discard candidate]</span></span>',
        '<span class="t-line t-ok">✓ Approved by operator · committed with 10m auto-revert safeguard</span>'
      ].join("")
    }
  };

  const previewEl = document.getElementById("terminal-preview");
  const postureEl = document.getElementById("terminal-posture");
  const metaEl = document.getElementById("terminal-meta");

  function renderDemo(key) {
    const demo = demos[key];
    if (!demo || !previewEl) return;
    previewEl.innerHTML = demo.html;
    if (postureEl) {
      postureEl.textContent = demo.posture;
      postureEl.classList.toggle("posture-amber", demo.amber);
    }
    if (metaEl) {
      metaEl.textContent = demo.meta;
    }
  }

  document.querySelectorAll(".term-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".term-tab").forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      renderDemo(btn.dataset.demo);
    });
  });

  renderDemo("sec-triage");

  const heroCmdEl = document.getElementById("hero-install-cmd");
  document.querySelectorAll(".qi-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".qi-tab").forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      const cmd = heroInstallCommands[btn.dataset.os];
      if (heroCmdEl && cmd) heroCmdEl.textContent = cmd;
    });
  });

  document.querySelectorAll(".inst-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.inst;
      document.querySelectorAll(".inst-tab").forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.querySelectorAll(".install-panel").forEach((panel) => {
        panel.classList.toggle("active", panel.dataset.panel === target);
      });
    });
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const filter = btn.dataset.filter;
      document.querySelectorAll(".filter-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.querySelectorAll(".tool-card").forEach((card) => {
        const show = filter === "all" || card.dataset.cat === filter;
        card.classList.toggle("hidden", !show);
      });
    });
  });

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetEl = document.getElementById(btn.dataset.copyTarget);
      if (!targetEl) return;
      const text = targetEl.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = "Copy";
          btn.classList.remove("copied");
        }, 1600);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(targetEl);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
    });
  });
})();

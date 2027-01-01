<p align="center">
  <img src="docs/assets/sift-code-logo.svg" alt="sift-code logo" width="112"/>
</p>

<h1 align="center">sift-code</h1>

<p align="center">
  <strong>A terminal-first AI agent for coding, cybersecurity, & network engineering. Built in Go & engineered around DeepSeek prefix-cache stability.</strong>
</p>

<p align="center">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="https://github.com/wyn-cmd/sift-code/releases">Releases</a> · <a href="./docs/SIFT_CODE_PLAN.md">Roadmap</a>
</p>

<p align="center">
  <img src="docs/assets/readme/sift-code-site-hero.png" alt="The sift-code project web page: a terminal-first AI for code, security, & network engineering, with a sec-triage session preview" width="900"/>
</p>

> [!NOTE]
> **Attribution & fork notice:** `sift-code` is an independent, terminal-only continuation forked from [**esengine/DeepSeek-Reasonix**](https://github.com/esengine/DeepSeek-Reasonix) (`studio` branch, final upstream release `v2.61.0`, archived 2026-11-12).
>
> Original copyright & the [MIT License](./LICENSE) are preserved. Since the fork, `sift-code` has been developed & maintained by a single maintainer, [wyn-cmd](https://github.com/wyn-cmd); it is not affiliated with or supported by the upstream authors.

## Why this fork exists

`sift-code` drops the Electron desktop app, the browser & network server frontends, SSH remote hosts, upstream cloud workers, & every upstream reporting channel (feedback, telemetry, crash reports, & accounts). What remains is a **lean, single-binary Go CLI & TUI** (`CGO_ENABLED=0`) that keeps:

- **DeepSeek prefix-cache efficiency:** stable prompt prefixes, cache-aware context pruning & compaction, & built-in DeepSeek presets alongside any OpenAI-compatible provider.
- **The full BubbleTea TUI:** full-screen & `--inline` modes, mouse wheel & drag-select copy, in-flight steering & message queuing, plan mode, per-turn checkpoint rewind, & the `-r` session picker.
- **Drop-in compatibility:** it still reads `~/.reasonix` configs, `REASONIX.md`, `AGENTS.md`, & `CLAUDE.md`, skills, hooks, MCP servers, & **editor ACP** (`sift-code acp`).

## Efficiency benchmark

**Tested on `sift-code 1.2.0` with DeepSeek Flash (`deepseek/deepseek-flash`) on 22 December 2026** (`sift-code 1.2.0` vs `Reasonix v2.61.0` on the same 15-prompt Go ledger feature and cleanup workload across 2 independent projects per variant, 65M combined token cap; 30/30 `go test ./...` passes on both).

| Metric | sift-code 1.2.0 | Reasonix v2.61.0 | Saving |
|---|---:|---:|---:|
| Prompt tokens | 29,109,378 | 34,858,470 | **−16.49%** |
| Completion tokens | 492,608 | 513,421 | **−4.05%** |
| Total tokens | 29,601,986 | 35,371,891 | **−16.31%** |
| Cache-hit rate | 99.16% | 99.34% | −0.18 pp |
| Steps | 181 | 200 | **−9.50%** |
| Tool calls | 335 | 380 | **−11.84%** |
| Total cost | **$0.419039** | **$0.446267** | **−6.10%** |

These results were measured on **`sift-code 1.2.0`** (before the follow-up `v1.2.0` compact exact-match receipt and `multi_edit` promotion fixes), widening savings over the **`sift-code 1.0.4`** baseline (17 December 2026: −10.14% total tokens, −2.13% cost, −0.50 pp cache-hit gap). Even with a 0.18 pp lower cache-hit rate, cutting 16.49% of prompt tokens and 4.05% of output tokens reduced total cost by **6.10%**.

See [docs/guide/benchmarks.html](./docs/guide/benchmarks.html) for the full methodology and comparison with `1.0.4`, and [docs/articles/benchmarks/index.html](./docs/articles/benchmarks/index.html) for the per-project breakdown and follow-up A/B test.

## Install

Prebuilt static binaries (`darwin`, `linux`, & unsigned `windows` CLI builds for `amd64` & `arm64`) are published on [GitHub Releases](https://github.com/wyn-cmd/sift-code/releases) with `SHA256SUMS`.

### macOS & Linux (one-line installer)

Installs the latest release to `~/.local/bin/sift-code`, verifies it against `SHA256SUMS`, & clears the macOS quarantine flag:

```sh
curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash
```

Install a specific release (e.g. `v1.2.3`) or into another directory:

```sh
VERSION=v1.2.3 INSTALL_DIR=/usr/local/bin \
  curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash
```

Or install manually from [GitHub Releases](https://github.com/wyn-cmd/sift-code/releases):

```sh
# Example: Linux amd64 (swap linux/amd64 for darwin/arm64, darwin/amd64, or linux/arm64)
curl -fsSLO https://github.com/wyn-cmd/sift-code/releases/download/v1.2.3/sift-code-linux-amd64.tar.gz
tar -xzf sift-code-linux-amd64.tar.gz sift-code
install -m 0755 sift-code ~/.local/bin/sift-code
```

### Windows (PowerShell or Command Prompt, unsigned CLI build)

Installs `sift-code.exe` to `%LOCALAPPDATA%\sift-code`, verifies `SHA256SUMS`, & adds it to your user `PATH`:

```powershell
irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1 | iex
```

Install a specific release (e.g. `v1.2.3`):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1))) -Version v1.2.3
```

> [!NOTE]
> Windows builds are currently unsigned. Both installers verify downloads against `SHA256SUMS` before extracting. The active tools (`nuclei_scan`, `nornir_get`, & `nornir_change`) need an OS sandbox, so they refuse to run on Windows.

### Upgrading

Check for or install updates from `wyn-cmd/sift-code` GitHub Releases:

```sh
sift-code upgrade --check
sift-code upgrade
```

## Build from source

Requires **Go 1.26+** (no Node or Electron).

```sh
git clone https://github.com/wyn-cmd/sift-code.git
cd sift-code
make build      # -> bin/sift-code
```

Cross-compile static binaries for macOS, Linux, & Windows (`amd64` & `arm64`):

```sh
make cross      # -> dist/sift-code-<os>-<arch>
```

## Quick start

```sh
sift-code setup                                         # configure DeepSeek or any OpenAI-compatible provider
sift-code                                               # start the interactive terminal UI
sift-code run "audit auth middleware"                   # headless or scripted run
sift-code --agent-composition builtin:sec-triage        # start in a security mode (see below)
```

## What it looks like

<p align="center">
  <img src="docs/assets/readme/sift-code-tui-preview.png" alt="Illustration of a sift-code TUI session running /sec-audit in builtin:sec-triage, with a redacted secret, findings, & the status footer" width="900"/>
  <br/>
  <sub>Illustration of a <code>builtin:sec-triage</code> session, from the project web page (<code>docs/index.html</code>).</sub>
</p>

## Security & network modes

Pick a mode with `--agent-composition <id>` at launch, or from the `/agent` menu in the TUI. Every mode below drops the file-editing tools & redacts secrets, tokens, & (optionally) private IPs & emails before anything reaches the model.

| Mode | For | Touches live systems? |
|---|---|---|
| `builtin:sec-triage` | Code, config, log, & incident-artifact triage | No |
| `builtin:net-diag` | Network diagnostics, packet captures, & pre-change modelling | Reads only |
| `builtin:sec-active` | Authorised web, port, & SQL-injection testing, plus TLS, DNS, & reachability probes | Yes, approval-gated |
| `builtin:web-pentest` | OWASP Top 10 & ASVS testing of one web application, with a coverage report | Yes, approval-gated |
| `builtin:net-change` | Device configuration changes through Nornir & NAPALM | Yes, approval-gated |

`builtin:operator`, started with `sift-code --self-owned`, puts all of these tools & the file-editing tools in one session. It is for systems you own or are authorised to test, & it keeps no edit-tool restriction.

### Tools

- **Built-in triage:** `secret_scan`, `log_triage`, `config_audit`, `net_calc`, `net_config_lint`, & `pcap_inspect`.
- **Scanners you install,** each run inside the same OS sandbox as the shell tool:
  - Semgrep (`semgrep_scan`), Trivy (`trivy_scan`), OSV-Scanner (`osv_scan`), Checkov (`checkov_scan`), Hayabusa (`evtx_hunt`), Suricata (`suricata_pcap`), Zeek (`zeek_pcap`), Gitleaks (`gitleaks_scan`, including git history), osquery (`osquery_query`), & kube-bench (`kube_bench`).
  - YARA or YARA-X (`yara_scan`, `engine: auto | yara | yara-x`).
  - tshark (`tshark_inspect`), which never loads your personal Wireshark Lua plugins or profiles.
  - `sift_tool`, the bridge to companion `wyn-cmd` CLIs.
  - `web_crawl` crawls one web application & runs an OWASP-style baseline audit. Manage it with `sift-code zap status` & `sift-code zap scope add|list|remove`.
    - It uses ZAP from `PATH`, or a pinned ZAP container you approve.
    - Without either, a built-in crawler runs, which only audits headers & cookie flags.
- **Ghidra reverse engineering:** `ghidra_inspect` runs headless Ghidra (`analyzeHeadless`) offline in a temporary project for an overview, function list, decompiled C, & cross-references on a workspace binary. Set `GHIDRA_INSTALL_DIR` or put `analyzeHeadless` on `PATH`; see `/ghidra`.
- **Interactive sessions:** `interactive_session` drives Metasploit's `msfconsole`, `gdb`, `radare2`, `nc`, `ssh`, `sqlmap`, `python`, or a shell in a real pseudo-terminal under the same OS sandbox as bash, across turns; no `tmux` is required. See `/interactive-session`.
- **Static binary analysis:** `binary_triage` parses an ELF, Windows PE, or Mach-O binary natively, never running it, & reports its architecture, mitigations, memory-unsafe imports, sections, strings, & the vulnerability classes its structure suggests.
  - Also reports whole-file entropy, known packer signatures (UPX, ASPack, VMProtect, & others), x86/x86-64 ROP gadget candidates, & WebAssembly magic. Read-only RE triage for CTF rev/pwn, firmware, & malware.
- **Crypto & forensics helpers:** `crypto_decode` decodes common encodings, brute-forces Caesar & single-byte XOR, & reports entropy & likely hash types.
  - `jwt_inspect` decodes a JWT's header & claims offline, flags alg=none, key headers, suspicious kid, & expiry anomalies, & checks an HMAC secret when given.
  - `file_carve` maps embedded files, finds data appended after a container ends, & hexdumps a region. All three are offline & read-only.
- **Memory forensics:** `volatility_inspect` runs an allow-list of read-only Volatility 3 plugins inside an isolated, networkless container with a read-only image mount & CPU/memory limits.
  - Run `sift-code volatility pull` once: it builds a pinned local image (Volatility 3 2.28.2, base image & wheels pinned by hash), so analysis itself never touches the network.
  - Check it with `sift-code volatility status`.
- **Disk forensics:** `disk_inspect` runs a fixed set of read-only Sleuth Kit commands (`mmls`, `fsstat`, `fls`, `istat`, `icat`) on a disk image, & `plaso_timeline` builds a super-timeline of it with plaso.
  - Both run in isolated, networkless containers with a read-only image mount & CPU/memory limits. Neither can write to the evidence or recover files to disk.
  - Run `sift-code disk pull` once: it builds the Sleuth Kit image from a pinned recipe & pulls the plaso image by digest, so analysis itself never touches the network.
  - Check it with `sift-code disk status`.
- **Live network state:** SuzieQ (`suzieq_query`), a read-only NetBox MCP preset (`sift-code mcp add --preset netbox`, or press `p` in the TUI's `/mcp` panel), & Batfish (`batfish_query`), whose local container starts only after you approve it.
- **Certificates:** `cert_inspect` reads X.509 certificates from a PEM bundle or DER file offline & reports expiry, key & signature strength, SANs, & how the bundle chains. It never decodes a private key.
- **Active scanning:** `nuclei_scan` reaches only targets in your scan scope or ones you approve, runs HTTP templates only, & never runs DoS, fuzz, brute-force, or intrusive templates. Manage it with `sift-code nuclei status`, `sift-code nuclei scope add|list|remove`, & `sift-code nuclei update-templates`.
  - `nmap_scan` is a TCP connect scan against one approved host. On Linux a plain port scan runs sandboxed & confined to the approved addresses; service-version detection & the vetted NSE scripts (`safe`, `default`, `discovery`, `version`) need `sift-code nmap network on`.
  - Manage it with `sift-code nmap status` & `sift-code nmap scope add|list|remove`.
  - `sqli_check` wraps sqlmap against one approved target: detection by default, with every attack action (dump, SQL query, OS command, file read or write) asking a person again. Manage it with `sift-code sqli status` & `sift-code sqli scope add|list|remove`.
  - `web_crawl` crawls one web application & runs an OWASP-style baseline audit with ZAP from `PATH` or a pinned container you approve, or a built-in crawler that only audits headers & cookie flags. Manage it with `sift-code zap status` & `sift-code zap scope add|list|remove`.
  - `mitm_proxy` starts a scoped, loopback-only HTTP/HTTPS MITM inspection proxy (`127.0.0.1`) with an ephemeral session CA (`.sift/proxy/ca.pem`, key kept in memory).
  - It rejects out-of-scope hosts with `403`, saves raw requests host-side in `.sift/proxy/req-<id>.http` for `web_crawl`/`sqli_check`/replay, & redacts cookies/auth headers before anything reaches the model.
  - `browser_read` supports `what="network_detail"` to inspect redacted request/response headers & capped text response bodies over CDP without leaking credentials into transcripts.
  - `net_probe` checks one host's TLS versions & cipher suites, DNS records & DNSSEC, or TCP reachability. Manage it with `sift-code netprobe status`, `sift-code netprobe scope add|list|remove`, & `sift-code netprobe resolver`.
  - `prowler_scan` audits one AWS account's configuration with Prowler, read-only, in a container whose only route out is a proxy for AWS API domains.
    - Run `sift-code cloud pull` once (about 3.4 GB), then pre-authorise accounts with `sift-code cloud scope add`.
    - Export `SIFT_AWS_ACCESS_KEY_ID` & `SIFT_AWS_SECRET_ACCESS_KEY` for an IAM identity with the SecurityAudit & ViewOnlyAccess policies. Root credentials are refused.
    - It works on Linux & AWS only.
- **Engagement record & reports:**
  - The host keeps a hash-chained ledger in `.sift/engagement/` of every sift tool call, scan approval, & saved file.
  - `sift-code engagement set|status|note|log|verify` manages the engagement: client, reference, who authorised it, & a testing window. With a window set, active scans outside it are refused.
  - `pentest_report` writes a pentest-format report as DOCX, PDF (the default pair), ODT, or Markdown. The model writes the narrative & findings; the host adds scope, authorisation, activity, & evidence hashes from the ledger.
    - Four templates set the look: `classic`, `modern`, `midnight`, & greyscale `mono`; `sift-code engagement templates` lists them.
  - `report_export` writes SARIF.
- **Device automation:** `nornir_get` reads device state; `nornir_change` shows you the diff each device computed & commits nothing you have not approved, with an automatic rollback timer.
  - Every device must be inside your device scope.
  - Set it up with `sift-code nornir setup` (needs [uv](https://docs.astral.sh/uv/)) & `sift-code nornir scope add`.

Run `sift-code doctor sift` to see which scanners are installed, how each tool is configured, & whether this host can confine the active tools.

Every adapter is tested against fake binaries in CI &, before a release, against the real tools: `make realbin` runs them in a pinned container under the real OS sandbox, then runs Batfish, SuzieQ, Nornir, Volatility 3, & NetBox as live services. It needs podman (or Docker), uv, & network access, so it stays out of CI.

### Skills

Built-in playbooks you invoke by name:

- **Security triage:** `/sec-audit`, `/web-vuln-review`, `/llm-redteam`, `/ad-review`, `/cloud-posture-review`, `/firmware-iot-review`, `/incident-triage`, `/mem-forensics`, `/linux-host-triage`, & `/web-log-intrusion`.
- **More triage:** `/container-image-audit`, `/vuln-prioritise`, `/k8s-audit`, `/detection-rule`, `/finding-methodology`, `/interactive-session`, & `/ghidra`.
- **OSINT & recon:** `/osint-recon` (passive-first 6-stage external recon & email/IdP/cloud posture) & `/geo-osint` (tool-verified geolocation & chronolocation with candidate board, OSM Overpass, & shadow math).
- **CTF & reverse engineering:** `/ctf` routes a challenge to `/ctf-rev`, `/ctf-crypto`, `/ctf-forensics`, `/ctf-osint`, `/geo-osint`, `/web-vuln-review`, or `/llm-redteam`. These do static analysis & vulnerability explanation; they do not generate exploits.
- **Network:** `/net-review`, `/linux-net-diag`, `/pcap-hunt`, `/dns-exfil-hunt`, & `/network-change-review`.
- **Active:** `/web-scan`, `/web-pentest`, `/nmap-scan`, & `/pentest-report`.

Reports map findings to MITRE ATT&CK techniques where they fit. See [Skills](./docs/SKILLS.md) for how to add your own.

## Editor & ACP compatibility

`sift-code` speaks standard **Agent Client Protocol (ACP) v1** over stdio (`sift-code acp`) & preserves the `_reasonix.io` ACP metadata extensions:

- **Any ACP client (VS Code, Zed, Neovim, & others):** configure it to launch `sift-code acp`.
- **The existing Reasonix VS Code extension (`SivanLiu.reasonix-agent`):** point the extension's binary path setting to `sift-code`, or symlink `reasonix -> /path/to/sift-code` on your `PATH`.

See [docs/ACP.md](./docs/ACP.md) for protocol details.

## Documentation

- **[`sift-code` architecture & development plan](./docs/SIFT_CODE_PLAN.md):** current status, invariants, & the contributor & agent verification checklist.
- [Guide](./docs/GUIDE.md) · [CLI reference](./docs/CLI.md) · [Configuration paths](./docs/CONFIG_PATHS.md)
- [ACP editor integration](./docs/ACP.md) · [Checkpoints & rewind](./docs/CHECKPOINTS.md)
- [Skills](./docs/SKILLS.md) · [Extensions](./docs/EXTENSIONS.md) · [Subagent profiles](./docs/SUBAGENT_PROFILES.md)

## Contributing & support

`sift-code` has one maintainer.

- Bug reports & pull requests are welcome on [GitHub](https://github.com/wyn-cmd/sift-code/issues); please follow the [contributing guide](./CONTRIBUTING.md).
- Report security issues privately, as described in [SECURITY.md](./SECURITY.md).
- Do not file `sift-code` issues against the upstream Reasonix repository.

## License

MIT, see [LICENSE](./LICENSE). Originally created by Huahui Yu & contributors at [esengine/DeepSeek-Reasonix](https://github.com/esengine/DeepSeek-Reasonix); maintained since the fork by [wyn-cmd](https://github.com/wyn-cmd).

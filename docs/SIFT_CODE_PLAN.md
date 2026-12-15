---
owner: "@wyn-cmd"
status: active
reviewed: 2026-12-15
---

# `sift-code` Architecture & Development Plan

> **For contributors & AI coding agents:** This document is the source of truth for `sift-code`'s architecture, non-negotiable invariants, completed phases, & remaining work. Always use a **feature branch → Pull Request → merge into `main`** workflow.

## Vision & Core Invariants

`sift-code` is a terminal-first Go 2.x coding, cybersecurity, & network engineering agent forked from [`esengine/DeepSeek-Reasonix`](https://github.com/esengine/DeepSeek-Reasonix) (`studio` branch, final upstream release `v2.61.0`, MIT License preserved).

Every change must uphold four non-negotiable invariants:

1. **DeepSeek Prefix-Cache Efficiency (0-Token Default Regression):**
   - Never inflate the unconditional built-in tool schema budget (`internal/tools/builtin/schema_budget.json`, 7,185 tokens) for default coding sessions.
   - Scope cybersecurity & network engineering tools strictly to opt-in agent compositions (`builtin:sec-triage`, `builtin:net-diag`), on-demand embedded skills (`invocation: manual` in `internal/ext/skill/builtincontent/`), or `use_capability` / MCP.
   - Verify with `go test ./internal/assembly/boot -run TestCompositionUnselectedAndStandardPreserveWireBytesAndLegacyStorage` & `go test ./internal/tools/builtin -run Budget`.
2. **Single Static Binary (`CGO_ENABLED=0`):**
   - Core native Go tools compile into `bin/sift-code` with zero CGo or external runtime dependencies (`make build`).
   - External CLIs (e.g. `wyn-cmd` tools, `tshark`, `semgrep`, `trivy`) integrate via allowlisted adapters (`sift_tool`) or MCP servers when present on `PATH`.
3. **Drop-In Compatibility:**
   - Preserve `~/.reasonix`, `REASONIX.md` / `AGENTS.md` / `CLAUDE.md`, `REASONIX_*` env vars, & **VS Code / editor ACP v1** (`sift-code acp` + `_reasonix.io` metadata).
   - Every new `config.toml` key must be declared with its security class in `internal/contract/settings/declare.go`.
4. **Safe-by-Default Artifact Handling:**
   - Security & network triage compositions (`builtin:sec-triage`, `builtin:net-diag`) exclude all file-mutation tools & enable automatic deterministic secret/PII redaction before LLM egress.

---

## Architecture Map

| Layer | Path | Responsibility |
| --- | --- | --- |
| Built-in Compositions | `internal/contract/agentcomposition/builtins.json` | Defines `builtin:general`, `builtin:minimal`, `builtin:sec-triage`, `builtin:net-diag` (+ `builtin-revisions.json`) |
| LLM-Egress Redaction | `internal/base/secrets/egress_redactor.go` | Session-scoped deterministic secret/PII redactor (`[REDACTED:KIND:N]`) |
| Runtime Choke Point | `internal/runtime/agent/run_loop.go` | Applies `EgressRedactor` to tool `Content` & `RawContent` before model history |
| Boot Wiring | `internal/assembly/boot/build.go` | Activates `sift.Register()` & auto-redaction for hardened compositions |
| Native Domain Tools | `internal/tools/sift/` | `secret_scan`, `log_triage`, `config_audit`, `sift_tool`, `net_calc`, `net_config_lint`, `pcap_inspect`, `osquery_query`, `suzieq_query`, `batfish_query`, `cert_inspect`, `report_export` |
| External Scanner Adapters | `internal/tools/sift/scanner_exec.go` + `*_scan.go`, `tshark_inspect.go`, `volatility_inspect.go` | `semgrep_scan`, `trivy_scan`, `yara_scan`, `tshark_inspect`, `gitleaks_scan`, `kube_bench`, `volatility_inspect` (isolated container) with typed arguments, no shell, & workspace-confined paths |
| Embedded Skills | `internal/ext/skill/builtincontent/` | Manual-invocation read-only playbooks (`/sec-audit`, `/incident-triage`, `/mem-forensics`, `/net-review`, `/pcap-hunt`, `/linux-net-diag`, `/ctf*`, & more) |
| CLI & TUI Controls | `internal/frontend/cli/`, `internal/session/control/slash_settings.go` | `--agent-composition`, `--redact`, & live `/redact [on\|off]` |

---

## Status & Phased Roadmap

### Phase 1: Presets & Hardened Egress Redaction (Done, `8ac5cbe58`)
- [x] Added `builtin:sec-triage` & `builtin:net-diag` compositions (read-only toolsets, excluding all file-mutation tools).
- [x] Implemented session-scoped deterministic `EgressRedactor` (`internal/base/secrets/egress_redactor.go`) wired into `internal/runtime/agent/run_loop.go`.
- [x] Added `Guarded` user-global `[secrets]` config keys (`egress_redaction = "auto" | "always" | "off"`, `redact_private_ips`, `redact_emails`).
- [x] Added `--redact` CLI flag & live `/redact [on|off]` TUI slash command with session redaction count.

### Phase 2: Hybrid Triage Tools, Skills & Registry Cleanup (Done, `5181a5ae4`)
- [x] Removed retired upstream hosted registry (`internal/ext/market/` & `serve/market*.go`).
- [x] Built native Go triage tools (`secret_scan`, `log_triage`, `config_audit`) & allowlisted `wyn-cmd` CLI bridge (`sift_tool`) in `internal/tools/sift/`.
- [x] Scoped registration strictly to `builtin:sec-triage` & `builtin:net-diag` in `internal/assembly/boot/build.go`.
- [x] Added embedded read-only skills `/sec-audit` & `/incident-triage` (`invocation: manual`).

### Phase 3: Network Engineering Helpers & Read-Only SSH Safety (Done, [PR #3](https://github.com/wyn-cmd/sift-code/pull/3))
- [x] Implemented `net_calc` (IPv4/IPv6 CIDR/subnet info, containment, overlap, splitting, well-known port lookup).
- [x] Implemented `net_config_lint` across Linux (`nftables`/`iptables`/WireGuard), Enterprise (Cisco IOS/NX-OS, Junos, Arista), Cloud/K8s (`NetworkPolicy`, VPC SG), & Proxy (`nginx`/HAProxy).
- [x] Implemented zero-dependency pure-Go `pcap_inspect` for classic `.pcap` & `.pcapng` captures (flows, protocols, TCP SYN/RST, DNS queries).
- [x] Added embedded read-only skills `/net-review`, `/pcap-hunt`, & `/linux-net-diag`.

### Phase 4: TUI Polish, Branding, `v0.1.0` Release, & Post-Release Self-Update (Done)
- [x] **CLI Branding:** Updated `--version` output (`sift-code <version>`) & `version --verbose` / `--json` (`upstream_base: DeepSeek-Reasonix v2.61.0`).
- [x] **`sift-code doctor sift` Extensions:** Reports `[secrets]` egress redaction policy, detected `wyn-cmd` CLIs (`sift.DetectInstalledTools()`), system net/sec CLIs (`tshark`, `tcpdump`, `mtr`, `dig`, `ss`, `nft`, `iptables`, `wg`, `semgrep`, `trivy`, `yara`, `osqueryi`, `nuclei`, `nmap`), & SSH config (`--json`).
- [x] **First Working Release (`v0.1.0`):** Published cross-compiled static archives (`darwin`, `linux`, & unsigned `windows` CLI `.zip` builds for `amd64`/`arm64` + `SHA256SUMS`) to `wyn-cmd/sift-code` GitHub Releases.
- [x] **CLI Self-Upgrade:** Re-pointed `internal/frontend/cli/upgrade.go` (`sift-code upgrade` / `--check`) directly at `https://api.github.com/repos/wyn-cmd/sift-code/releases` with `sift-code-<os>-<arch>` + `SHA256SUMS` verification & removed the retired `crash.reasonix.io` gateway fallback.
- [ ] **Post-Release Follow-ups (Optional):** Polish direct GitHub/local installer (`internal/ext/installsource/`).
- [x] **Studio subsystems removed:** the self-updater (`update`, `appupdate`, `delta`, `installlayout`), computer use, & the serve hub's desktop-host features (ask broker, hosted browser, device share, & pairing, loopback gate).
- [x] **Upstream reporting removed:** feedback, CLI telemetry, crash reports, & reasonix.io accounts (`login`, `whoami`, `logout`, `report`).
- [x] **Network frontends removed:** the `web` & `serve` commands & SSH remote hosts (`remote`, `/remote`, remote panes, WSL, the provider broker). The serve hub stays as the TUI's in-process backend.
- [x] **OpenRouter preset** sends no attribution headers, & an install still holding the shipped ones has them dropped on load.

### Phase 5: Cybersec & NetEng Ecosystem Expansion (Groups 1 to 7 done)
Optional integrations, never bloating default schemas. The ten candidates ship in four groups ordered by risk.
Each group is one release, & a group does not start until the one before it is merged.

Every external CLI adapter has:
- typed arguments, never free-form argv, & workspace-confined paths;
- failure causes carried as sentinels: `ErrScannerMissing`, `ErrScannerTimeout`, `ErrScannerUnconfined`, `ErrPathOutsideWorkspace`, `ErrScannerOutput`;
- the bash OS sandbox spec around the launched process.

#### Group 1 -> `v0.2.0`: Local artifact scanners (Done)
Read-only scanners over files already in the workspace. Registered only for hardened compositions; `sec-triage` gets all four, `net-diag` gets `trivy_scan` (IaC) & `tshark_inspect`.
- [x] **Semgrep** → `semgrep_scan`: `--metrics=off`, `--disable-version-check`; rules from a workspace path or a `p/<pack>` only (`auto`, URLs, `r/`, `s/` refused with `ErrRuleSource`).
- [x] **Trivy** → `trivy_scan`: modes `vuln`, `misconfig`, `secret`, `license`, `sbom` (CycloneDX). Offline & telemetry-off by default through `TRIVY_*` env, so older releases ignore options they lack; `update_db: true` opts into downloads. Secret `Match` text & passing checks never reach the model.
- [x] **YARA** → `yara_scan`: `yara -w -N [-r] [-s]` (YARA ≥ 4.0); reports rule → file & string ids/offsets, never matched bytes.
- [x] **tshark** → `tshark_inspect`: `-n -r` only (no live capture, no name resolution, no `-w`); fixed modes `protocols`, `conversations`, `endpoints`, `http`, `dns`, `tls_sni`, plus `packets`/`fields` with a validated display filter & field names.
- [x] Skills `/sec-audit`, `/incident-triage`, `/pcap-hunt` point at the new tools.
- Verified against real binaries: all four, in `v0.8.0` (see Phase 6).
- The gaps carried forward from here (YARA-X, tshark Lua plugins, unsandboxed `sift_tool`) are closed in `v0.8.0`.

#### Group 2 -> `v0.3.0` Live read-only state (Done)

**osquery -> `osquery_query`** (`sec-triage`, `net-diag`)
- Accepts exactly one `SELECT` with an optional leading `WITH`. A SQLite tokeniser (`sqlselect.go`) enforces this so `'; ATTACH'` inside a string or a `replace()` call is fine.
- Refuses with `ErrQueryRejected` before `osqueryi` starts on a second statement, `ATTACH`, `PRAGMA`, DML, `WITH ... DELETE`, bound parameters, `load_extension`, `readfile`, or `writefile`.
- Launched under the bash sandbox spec with extensions, events, the database, logging, & the carver disabled.
- Disables network-reaching tables (`curl`, `curl_certificate`, `carves`, `prometheus_metrics`, & the cloud metadata tables).
- Wraps the query in `LIMIT max_rows+1` (default 200, max 1000) with a 30 s timeout (max 120 s).

**NetBox MCP -> `sift-code mcp add --preset netbox [--as <name>]`**
- Installs a pinned `uvx netbox-mcp-server@1.5.1` with `read_only = true` & `load = "always"` & caches its schema during the install probe.
- Stores `NETBOX_URL` & `NETBOX_TOKEN` only as `${VAR}` references & checks them before the install probe.
- Enforces the new per-server `read_only` key in `[[plugins]]` & `.mcp.json`, both live & from the schema cache.
- Registers only tools the server annotates with `readOnlyHint` (and not `destructiveHint`) under `read_only`, & `mcp trust` cannot accept the others.
- Raises a `mcp_tools_read_only_withheld` operator notice naming any withheld tools.
- Keeps `mcp: inherit` in `net-diag` so a configured NetBox server is visible without becoming a startup requirement (`optional` applies to tools only).
- Keeps an always-loaded server pinned in a live `select` composition's schema once cached, since `net-diag` has no `use_capability` to reach a deferred server.

**SuzieQ -> native `suzieq_query`** (`net-diag` only, since no official SuzieQ MCP server exists)
- Sends GET-only requests against the SuzieQ REST API v2. Tables, per-table verbs, & filters are validated before any request (`ErrSuzieQRejected`).
- Reads the server URL from user-only `[sift.suzieq] url` so a project `reasonix.toml` cannot set the section.
- Resolves the API key from credential sources under `api_key_env` (default `SUZIEQ_API_KEY`) & sends it in the `access_token` header, never in the URL.
- Keeps `verify_tls` enabled by default & refuses redirects because Go forwards custom headers such as the key on a redirect.
- Reports typed failure causes via `ErrSuzieQNotConfigured`, `ErrSuzieQKeyMissing`, `ErrSuzieQUnauthorized`, `ErrSuzieQRequest`, & `ErrSuzieQUnavailable`.

**Also**
- `sift-code doctor sift` reports the SuzieQ endpoint (credentials stripped), whether its key is set, & the `read_only` MCP servers.
- Skills `/linux-net-diag`, `/net-review`, & `/incident-triage` point at the new tools.
- Verified by unit tests, a bubblewrap run (a forbid-read root stays unreadable to `osqueryi`), & a `boot.Build` effect test.
- The effect test drives `net-diag` model calls to a fake `osqueryi` & a stub SuzieQ server, verifying that results reach the provider with a planted token redacted.
- A second effect test puts a read-only NetBox server's tools in the `net-diag` schema & calls one while its write & destructive tools stay out.
- The built binary was run end to end against stand-ins (`mcp add --preset netbox`, then `net-diag` calling NetBox, SuzieQ, & `osqueryi`, with secrets redacted in every result).
- Run against real osqueryi, `netbox-mcp-server` 1.5.1 on NetBox 4.4, & a live SuzieQ server in `v0.8.0`; the `/mcp` panel gained a preset picker there too.
- Known gap where `read_only` trusts the server's own annotations. It narrows a well-behaved server rather than containing a hostile one.

#### Group 3 -> `v0.4.0` Pre-change modelling (Done, [PR #10](https://github.com/wyn-cmd/sift-code/pull/10))

**Batfish -> native `batfish_query`** (`net-diag` only)
- Speaks the Batfish v2 coordinator API directly from Go so no `pybatfish` or Python runs on the host.
- Zips a workspace folder (`config_dir`, plus `before_dir` for a before/after comparison) into a content-addressed snapshot. A folder already in Batfish's layout (`configs/`, `hosts/`, ...) is kept as it is, otherwise every file is treated as a device config.
- The folder must resolve inside the workspace after symlinks, & symlinks & dot-entries inside it are skipped rather than followed. Limits are 5000 files, 16MB per file, & 128MB total.
- Runs one of 26 allow-listed analysis questions. Parameters may only set the variables the server's own template declares, so a call cannot reach a question's assertion, exclusions, or class.
- Refuses bad input with `ErrBatfishRejected` or `ErrBatfishSnapshot` before anything is started.
- Uses whatever Batfish already answers on `127.0.0.1:<port>`. When nothing answers, it asks for a fresh `container_start` approval. No approval mode answers it, no session grant is offered, & a session with no approver (headless or sub-agents) gets `ErrBatfishApprovalRequired`.
- Starts `batfish/batfish` 2026.08.27.3685 pinned by digest with podman (else docker), published only on `127.0.0.1`, with no host mounts, `--cap-drop ALL`, `no-new-privileges`, a memory limit, a pids limit, & the label `io.sift-code.managed=batfish`.
- `sift-code batfish status` reports the service & container state, & `sift-code batfish stop` removes only containers carrying that label.
- User-only `[sift.batfish]` holds `runtime`, `port` (default 9996), & `memory` (default `8g`), & `doctor sift` reports them.
- Typed failures include `ErrBatfishNoRuntime`, `ErrBatfishConfig`, `ErrBatfishStartDenied`, `ErrBatfishStart`, `ErrBatfishUnavailable`, `ErrBatfishQuestion`, & `ErrBatfishTimeout`.
- Verified by unit tests against a stub coordinator & a fake runtime, a control test showing YOLO does not answer the start prompt, & two `boot.Build` effect tests (answers reach the provider redacted, & a headless run never asks the runtime to run anything).
- Run against the real pinned Batfish container in `v0.8.0`.

#### Group 4 -> `v0.5.0` Active, approval-gated tools (Done)
- [x] **Nuclei** (`nuclei_scan`, new `builtin:sec-active` composition, while `sec-triage` stays read-only)
  - Scope is a user-only `[sift.nuclei] scope` list of hosts, `*.domain`, addresses, & CIDRs. `sift-code nuclei scope add|list|remove` edits it, & a project config cannot widen it.
  - Approval asks freshly for any target outside scope (once, this session, or always, which adds it to scope). Auto-approve modes cannot answer it, & with nobody to ask the scan is refused.
  - Confinement refuses the scan unless the OS sandbox can confine egress. The scan's only route out is a proxy that admits the approved host alone, while loopback, link-local, & metadata addresses are refused.
  - Run uses HTTP templates only, excludes `dos`, `fuzz`, `bruteforce`, & `intrusive`, rate-limits requests (default 50 rps), & disables update checks & interactsh. Supports `quick`, `cves`, `full`, or a workspace template folder.
  - Results are de-duplicated & severity-ranked, & the full JSONL is saved under `.sift/scans/`.
  - Setup uses `sift-code nuclei status`, `sift-code nuclei update-templates`, & `doctor sift`. A `/web-scan` skill drives a scan end to end.
- [x] **Nornir** (`nornir_get` in `net-diag` & `net-change`, & `nornir_change` only in the new `builtin:net-change` composition)
  - Runtime uses an embedded runner script on a pinned venv (nornir 3.6.1, nornir-napalm 0.6.0, & napalm 5.2.0) that `sift-code nornir setup` builds with uv. The runner runs in the OS sandbox & reads only the inventory files the host vetted.
  - Scope requires every device address to fall inside a user-only `[sift.nornir] scope` (`sift-code nornir scope add|list|remove`), for reads as well as changes, so an edited inventory cannot send credentials elsewhere. Credentials come only from environment variables & are scrubbed from output.
  - Reads allow only listed NAPALM getters (no `get_users`) & `show` commands with output filters.
  - Changes support NAPALM core drivers only. Each device computes the diff of the candidate, & the user approves that diff every time (no session or saved grants, & auto-approve cannot answer).
  - Commit re-checks the diff & skips any device whose diff changed. `revert_in` (default 300 s) rolls a device back if it stops answering, & every change is recorded under `.sift/changes/`.

#### Group 5 -> `v0.6.0` Detection, exposure, & intelligence (Done)
- [x] **Gitleaks** (`gitleaks_scan` in `sec-triage`)
  - Scans git history (`mode: "git"`, optional `max_commits`) or a folder (`mode: "dir"`) in the OS sandbox with `--redact`.
  - Never renders the secret or the author's email. Honours the repo's `.gitleaks.toml`, & needs gitleaks 8.19 or later.
- [x] **Exploitation intelligence**
  - `sift-code intel update` downloads the CISA KEV catalogue & the EPSS scores into the user cache through the configured proxy, & checks each feed's shape before saving.
  - The directory is recorded in user-only `[sift.intel] dir`, while `sift-code intel status` & `doctor sift` report feed versions.
  - `trivy_scan` (vuln mode) lists KEV entries first & tags each finding with KEV, ransomware use, & EPSS, & `ioc_extract` does the same for CVEs.
  - Lookups are local, so no CVE list leaves the machine.
- [x] **Sigma** (`sigma_check` in `sec-triage`)
  - Validates required fields, enums, the UUID, ATT&CK tag form, logsource, modifiers, & the condition grammar.
  - Optionally tests rules against JSON, JSON-lines, or text logs. Aggregations after `|` are refused, & encoding modifiers are reported as untested.
  - The `/detection-rule` skill drafts, validates, & tests a rule.
- [x] **Kubernetes** (`kube_bench` in `sec-triage`)
  - Runs the CIS benchmark on the current node with only enumerated targets & a validated benchmark name, & lists FAIL & WARN checks with their remediation.
  - The `/k8s-audit` skill pairs it with `trivy_scan` misconfig scanning & an RBAC review.
- [x] **Indicators** (`ioc_extract` in `sec-triage` & `net-diag`)
  - Offline extraction of URLs, domains, IPv4 & IPv6, emails, hashes, & CVEs, refanging inputs & defanging outputs.
  - Private ranges & file-name look-alikes are excluded by default.
- Verified by unit tests against fixtures & fake binaries, & by the `boot.Build` effect test showing each tool reaches the provider only for its compositions.
- Run against real gitleaks & kube-bench binaries in `v0.8.0`; not yet against a live cluster.

#### Group 6 -> `v0.6.0` Static binary analysis & CTF readiness (Done)
- [x] **`binary_triage`** in `sec-triage` performs native (no subprocess) static analysis of a workspace binary, never executing it.
  - Reports ELF class/arch/type, mitigations (NX, PIE, RELRO, canary, FORTIFY, RPATH, stripped), memory-unsafe imports, interesting symbols, W+X sections, bucketed strings, & a factual attack-surface summary.
  - Other formats get magic detection & strings.
- [x] **CTF skills** route a challenge via `/ctf` to `/ctf-rev` (static RE & pwn bug explanation), `/ctf-crypto` (scheme & weakness-class analysis), or `/ctf-forensics` (pcap, stego, carving, & artifact recovery).
  - `doctor sift` now reports common RE/forensics CLIs (`objdump`, `readelf`, `nm`, `binwalk`, `exiftool`, `steghide`, `foremost`, `radare2`, `gdb`, & `john`).
- [x] **`crypto_decode`** in `sec-triage` provides offline decoding (base64, base32, hex, url, ascii85, base58), Caesar & single-byte XOR brute force scored for English, frequency & index of coincidence, & hash-shape identification without recovering real cryptographic keys.
- [x] **`file_carve`** in `sec-triage` builds a read-only structure map of embedded signatures, the container's logical end (PNG, JPEG, PDF, ZIP), appended data with a preview & the `dd` command to carve it, & a hexdump op without writing anything.
- Scope is static analysis & vulnerability explanation only. Exploit generation is deliberately not built, so the skills name & locate a bug class & explain why it is reachable while stopping short of a working payload.
- `sift-code` is model-agnostic, so the analysis output is available to whatever model the user configures.

#### Group 7 -> `v0.7.0` Memory forensics (Done)
- [x] **Volatility 3** (`volatility_inspect` in `sec-triage`) parses untrusted memory images inside an isolated, networkless container with read-only mounts & resource caps.
  - Sandbox design launches `podman` (else `docker`) with `--rm`, `--pull never`, `--network none`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=256m`, & `-e HOME=/tmp` / `XDG_CACHE_HOME=/tmp/.cache`.
  - Container limits enforce `--memory` (default `4g`), `--cpus` (default `2`), `--pids-limit 256`, `--cap-drop ALL`, `--security-opt no-new-privileges`, & a unique `sift-code-vol-*` name cleaned up with `rm -f` on timeout.
  - Mounts only the single workspace-confined regular image file read-only at `/evidence/image` (rejecting symlinks & traversal outside the workspace) & an optional user-configured local ISF symbols folder read-only at `/symbols`.
  - Runs Volatility 3 with `--offline -r json` against a strict allow-list of read-only Windows, Linux, macOS, & banner/ISF plugins (deliberately excluding credential dumpers such as `hashdump`, `cachedump`, & `lsadump`, & exposing no file-dumping flags).
  - Flattens `__children` tree rows cleanly into bounded tabular output with optional case-insensitive `filter` matching before `max_rows` truncation (default 200 rows, max 1000, stdout capped at 16 MiB, rendered output capped at 24 KiB, timeout default 120 s / max 600 s).
  - User-only `[sift.volatility]` settings (`runtime`, `image`, `memory`, `cpus`, `symbols_dir`) are declared `Guarded` & cannot be overridden by project configs.
  - CLI management uses `sift-code volatility status`, `sift-code volatility pull` (explicit so analysis never touches the network; builds the default image from an embedded recipe since `v0.8.0`), & `sift-code volatility stop` (removes stray labelled containers), & `sift-code doctor sift` reports Volatility settings.
  - Added the `/mem-forensics` read-only embedded skill & updated `/ctf-forensics` & `/incident-triage` to drive `volatility_inspect`.
  - Verified by unit tests against a stub container runtime, user-only config scoping tests, & `boot.Build` effect tests confirming `volatility_inspect` reaches the provider only for `builtin:sec-triage` & secrets in its output are redacted before LLM egress.
  - Run against a real Volatility 3 image in `v0.8.0`, which also fixed SELinux hosts & the missing default image (see Phase 6).

### Phase 6: `v0.8.0` Hardening & real-binary verification
Closes the gaps Phase 5 carried forward & runs every adapter against the real tool it drives.

**Hardening**
- `sift_tool` now runs its allow-listed CLIs inside the same OS sandbox spec as the other adapters, with the same typed failure causes.
- `tshark_inspect` points `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, & `WIRESHARK_CONFIG_DIR` at an empty per-run directory, so personal Lua plugins & profiles never load.
- `semgrep_scan` keeps its settings, log, & version cache in a per-run write root. `trivy_scan` grants its cache directory only when `update_db` is set. Both failed under the sandbox's read-only `$HOME`.
- `volatility_inspect` passes `--security-opt label=disable`, because SELinux refuses an unlabelled bind mount & relabelling would rewrite the evidence's xattrs. Network, read-only root, dropped capabilities, & `no-new-privileges` are unchanged.
- `sift-code volatility pull` builds the default image (`localhost/sift-code-volatility3:2.28.2`) from a recipe embedded in the binary. A configured `[sift.volatility] image` is still pulled as named.
  - The recipe pins `python:3.12-slim` by digest & the Volatility 3 2.28.2 & pefile wheels by hash, installed with `--require-hashes --no-deps`.
  - The previous default, `ghcr.io/volatilityfoundation/volatility3:stable`, does not exist.
- `suzieq_query` renders `summarize`'s per-namespace object as one row per namespace instead of failing.
- `sift-code nornir setup` runs `uv python install 3.12` first, so it works where uv's Python downloads are `manual` (Fedora's packaged uv).

**Missing features**
- `yara_scan` gains `engine` (`auto` | `yara` | `yara-x`). YARA-X gets its file list on stdin with symlinks skipped, since `yr` follows them. `auto` prefers `yara`, whose `-N` refuses symlinks itself. `doctor sift` reports `yr`.
- The `/mcp` TUI panel opens a preset picker with `p`. A preset whose environment is missing shows what to set & cannot be installed. `GET /mcp/presets` serves the list, & an install by preset name ignores any launch fields the caller sends.

**Real-binary verification (`make realbin`)**
- `scripts/realbin/run.sh` builds a Debian image with pinned, checksum-verified YARA, YARA-X 1.25.0, tshark, Semgrep 1.189.0, Trivy 0.77.0, gitleaks 8.30.1, osquery 5.24.1, kube-bench 0.17.0, & Nuclei 3.11.1. It runs the adapters inside it under the real bubblewrap sandbox; Nuclei targets a separate canary container.
- `scripts/realbin/services.sh` runs Batfish, SuzieQ (demo data), Nornir (real NAPALM EOS driver against a fake eAPI), Volatility 3 2.28.2, & NetBox 4.4 through the shipped `netbox` preset & `builtin:net-diag`.
- Running them found the yr list file, Semgrep, Trivy, SuzieQ, Nornir setup, & SELinux failures fixed above. None showed up in fake-binary tests.
- Needs podman (or `SIFT_REALBIN_RUNTIME=docker`), uv, & the network, so it stays out of CI.

**Docs**
- Both READMEs carry the site's logo & two images from the project web page, state that the fork has one maintainer, & describe the `v0.8.0` tools. `README.zh-CN.md` is now a translation of the English README instead of the archived upstream one.

**Still open**
- `volatility pull` has been verified with podman only; the Docker build path is untested.
- `read_only` MCP still trusts the server's own annotations.
- kube-bench has not been run against a live cluster; no adapter has been run on macOS's Seatbelt sandbox.

---

### Phase 7: `v0.9.0` Native analysis depth (Done, [PR #17](https://github.com/wyn-cmd/sift-code/pull/17))
Pure-Go additions, no subprocess & no network. Verified by unit tests; `binary_triage` against Go-built Windows & macOS binaries (thin & universal).

- [x] **`binary_triage` reads Windows PE & Mach-O** (`binary_triage_pe.go`, `binary_triage_macho.go`).
  - PE: ASLR (including stripped relocations), DEP, CFG, the `/GS` cookie read from the load config, force-integrity, AppContainer, Authenticode presence, & .NET.
  - PE: injection, execution, & persistence imports, section entropy, packer section names, W+X sections, & overlay size.
  - Mach-O (thin or universal): PIE, stack canary, executable-stack & heap flags, code signature, FairPlay encryption, RPATH, W+X segments, & memory-unsafe imports.
- [x] **`sigma_check` tests legacy aggregations:** `count`, `min`, `max`, `avg`, & `sum`, with `by` & a `timeframe` sliding window. A rule whose events lack a parseable timestamp is reported as not tested instead of guessed. `near` is still refused.
- [x] **`cert_inspect`** (`sec-triage`, `net-diag`) reads X.509 certificates from a PEM bundle or DER file, offline, & reports validity, SANs, key & signature strength, role, fingerprint, how the bundle chains, & findings. Private keys in the file are never decoded.
- [x] **`report_export`** (`sec-active` only) writes SARIF 2.1.0 & Markdown under `.sift/reports/` from findings the model passes.
  - It validates CWE & ATT&CK ids, orders by severity, & SHA-256 hashes the cited evidence files.
  - It writes only under `.sift/reports/`, so it is kept out of the read-only `sec-triage`; widening that is a decision for the owner.
- [x] **Approval grants are per scanner:** the active-scan subject is `<scanner>:<target>`, so allowing a target for one scanner never covers another, & "always allow" adds it to that scanner's own scope list.
- [x] **Engagement ledger** (`engagement_ledger.go`, `engagement_log.go`): the host appends one hash-chained line per sift tool call, per active-scan authorisation decision, & per file it saves, to `.sift/engagement/ledger.jsonl`.
  - Every sift tool is wrapped when it registers, so no tool has to remember to log. Arguments are hashed, never stored; credentials embedded in a URL target are masked.
  - Appends are locked across threads & processes, & read only the file's tail, so cost does not grow with the engagement.
  - `engagement_log` (`sec-triage`, `sec-active`) lets the model read it & says whether the chain holds; `sift-code engagement log|verify [CHAIN-HEAD]` does the same for a person.
  - An authorisation that cannot be recorded is refused, so no scan runs unrecorded.
- [x] **Testing window** (`[sift.engagement] window_start|window_end`, user-only): an active scan outside it is refused even when the target is in scope. A window that cannot be read closes instead of opening.
  - `name`, `client`, `reference`, `authorised_by`, & `tester` are recorded & printed in reports.
  - Managed with `sift-code engagement status|set|clear|note`; `sift-code doctor` shows the window state. `note` puts a person's own words (a scope change agreed by phone) on the ledger.
- [x] **`pentest_report`** (`sec-active`) writes a pentest-format report as **DOCX, PDF, ODT, or Markdown**; with no format named it writes DOCX & PDF.
  - A `template` argument, or the user-only `[sift.engagement] report_template`, picks the look: `classic` (navy), `modern` (teal band), `midnight` (dark cover), or `mono` (greyscale for printing).
  - Opened in WordCraft, the DOCX & ODT of every template laid out as intended.
  - The model supplies the executive summary, methodology, findings, recommendations, & limitations. The host adds the cover, document control, scope & authorisation record, tools used, evidence register with SHA-256 hashes, & an integrity statement, all from the ledger.
  - A CVSS 3.1 vector is scored by the host (`report_cvss.go`) & sets the severity, so a stated severity cannot drift from its metrics. A finding with no vector is marked not scored.
  - Each finding is checked against the ledger: a target no tool call mentions, evidence changed since the host saved it, & a broken chain all raise warnings the model must pass on. The report states it is a draft for human review.
  - Writers are pure Go: OOXML & ODF packages (`report_office.go`) & a PDF writer that embeds the Go fonts (`report_pdf.go`), so the single static binary holds. Characters the font lacks (for example emoji) print as `?`.
  - The gather-then-write workflow lives in the tool description & the `sec-active` persona.
  - The `/pentest-report` playbook (`builtincontent/pentest-report/SKILL.md`) is embedded but reserved for the user (`disable-model-invocation`). The model never sees it in its listing; only a typed `/pentest-report` starts it, so it does not count toward the 4,000-character skills listing.
  - Verified: unit tests, a `boot.Build` effect test, XML well-formedness & package structure of DOCX & ODT, & PDF structure plus text extraction & page images with poppler. **Opened in WordCraft**: its validator passes every DOCX, & the DOCX & ODT of each template render as intended.
- [x] **`nmap_scan`** (`sec-active`): TCP connect scan with vetted NSE scripts, on the host network once the user opts in. See Future: Active testing for the trade-off.

### Authorisation & scope model for active testing (Approved by the owner 2026-12-15; built in `v0.9.1`)

This is what an active scanner (`nuclei_scan` & `nmap_scan` today, any later adapter) must satisfy before it sends a packet. All of it is built in `v0.9.1` unless marked **(open)**.

- **Who authorises:** only the user. Scope, rate limits, the testing window, & the engagement record live in the user's own config; a project file, a model, & a sub-agent cannot set them. YOLO & other approval modes cannot answer an active-scan approval.
- **Recorded authorisation is a precondition:** an active adapter refuses to run, with a typed sentinel & before any scope or approval check, unless the engagement record holds `reference` & `authorised_by`, or the user has recorded `--self-owned`.
  - The refusal names what is missing & how to supply it, & is written to the ledger as `no-engagement`.
  - `--self-owned` is the user's attestation that the systems are theirs. It records "authorised by: the operator, own systems" on the ledger & the report. It does **not** widen scope: scope lists, the window, & per-target approval still apply.
  - The record is host-wide user config, so a sub-agent inherits it. It adds no authority: a sub-agent still has no active-scan approver, so any out-of-scope target is refused, & it cannot edit the record.
  - A foreground sub-agent inherits its parent's prompt path, so it can show the user the form, which the user fills in. A sub-agent with no prompt path is refused.
- **How the record is collected:** by a host-owned form, never by the model.
  - A tool the model can call takes no values from it; the host shows the user the fields (reference, authorised by, optionally client, name, window, or the self-owned choice).
  - No approval mode can answer it, & a session with no approver is refused. A blank required field or a cancelled form writes nothing & returns a typed refusal.
  - The host writes the record & appends it to the ledger as entered by the user at the prompt.
  - The form is `engagement_request` (`sec-active` & `operator`). It uses the controller's `Elicitor`, the same host-side prompt MCP forms use, with typed fields. The model's arguments are ignored, so it cannot supply values.
  - A model that types the values itself, in chat or through a shell, could invent them, so the shell must not be able to write the user config.
  - Verified on Linux (bubblewrap): a sandboxed shell gets "Read-only file system" writing under `$HOME`. Not verified on macOS Seatbelt.
  - On Windows it holds only with the write-restricted token on, so there the form & the command line are the only trusted routes.
  - `sift-code engagement set reference|authorised_by|self_owned` is the command-line route.
- **What is authorised:** a target the user listed in the scanner's scope, or one the user approves when asked (once, for the session, or added to that scanner's scope). A grant for one scanner never covers another. Resolved addresses are pinned, & the OS sandbox lets the scan reach only those.
- **When:** if a window is set, only inside it. Outside it, or with a window that cannot be read, the scan is refused with no prompt.
- **What is recorded:** each decision (in scope, approved, declined, no one to ask, outside the window, no authorisation recorded) with the target, its addresses, & the scope at that moment; each tool call; each saved file with its hash. A decision that cannot be recorded is a refusal.
  - **(open)** A ledger entry does not say whether the root agent or a sub-agent made the call: the tool context carries no agent identity, so recording it needs plumbing in `runtime/agent`.
- **What it does not give you:**
  - The ledger shows an entry edited, removed, or reordered. It is not keyed, so someone with write access to the workspace who recomputes every hash can rewrite it. A report prints the chain head so it can be kept elsewhere & checked with `sift-code engagement verify CHAIN-HEAD`.
  - A model with workspace write access can still write other files in the workspace. The ledger records what the host observed, not what a shell command did to the filesystem.
  - It does not decide whether the user is entitled to test a target. `reference` & `authorised_by` make the user name that authority; they cannot prove it exists.
- **Shared scope:** `[sift.engagement] scope`, edited with `sift-code engagement scope list|add|remove`, is read by every active scanner (`nuclei_scan`, `nmap_scan`) beside its own list.
  - An "always allow" approval still adds to that scanner's own list only.
  - Nornir keeps its separate list, because its scope guards where credentials may go.
- **Upgrade note:** an install that runs Nuclei or nmap with an empty record is refused after this lands. The release notes say so.

---

### Future: Plugin packages & extensions (Planned)

- **Goal:** install & run plugin packages under sift-code's own branding, trust, & sandbox rules.
- A package bundles skills, agents, commands, MCP servers, & Manifest v2 extensions as one unit.
- Code extensions built with the Go SDK (`sdk/go`) are part of the same goal.
- **Status:** the upstream plugin install path is still in the tree. Its guide (`PLUGIN_PACKAGES.md`) targeted the removed Studio market & is removed until this lands.
- `EXTENSIONS.md`, `EXTENSION_PROTOCOL.md`, & `EXTENSION_RUNTIME_V2*.md` stay as developer reference, because the protocol generator, the SDK, & their tests read them.
- The user guide does not present plugins or extensions as supported until this lands.
- **Done when:** a package from a source sift-code controls installs, loads, & shows in `doctor capabilities`.
- Also: an SDK extension from `sdk/go/examples` runs inside it, both have tests, & a new guide documents them.

---

### Future: Active testing & offensive-security tools (Planned, not started)

Three candidates for authorised testing. Each follows the Nuclei precedent in Phase 5 Group 4.
- A user-only scope list, & a fresh approval for any target outside it.
- OS-sandbox egress confinement, typed arguments, & redaction before LLM egress.
- No place in the default tool schema budget: each registers only for an opt-in composition.

- **Nmap scripts** (`nmap_scan`, `sec-active`, shipped in `v0.9.0`)
  - A TCP connect scan with typed ports, an allow-list of NSE scripts, & XML parsing; the full XML is saved under `.sift/scans/`. Verified against the real binary with `make realbin`: open port, service version, `http-title` output, & a closed port.
  - It allows the `safe`, `default`, `discovery`, & `version` categories & refuses `dos`, `brute`, `exploit`, `intrusive`, `fuzzer`, `malware`, `external`, & `broadcast`. Script names are checked against `script.db`; script arguments are never accepted.
  - It reuses the Nuclei scope pattern (`[sift.nmap] scope`), per-scanner approval, the testing window, the ledger, rate limits, & a bounded timeout. Targets are single hosts resolved by the host; loopback & link-local addresses are refused.
  - **It runs on the host network.** `nmap --proxies` relays only version detection & NSE traffic, never the `-sT` port probes, so under the egress proxy every port read `filtered`. The filesystem stays confined, but the OS no longer stops a script reaching other hosts.
  - Because of that, host-network use is a separate user-only opt-in: `sift-code nmap network on` (`[sift.nmap] host_network`). Without it the tool refuses to run & asks nobody.
  - What still limits off-target traffic: the script categories above, no script arguments, `-n` (no name lookups), & nmap's default HTTP redirect rule, which follows only the same host or domain, port, & scheme.
  - Not done: a sandbox primitive that forwards TCP to the approved addresses would restore kernel-level confinement (it touches `internal/safety/sandbox`, a sensitive path). A native Go connect scanner would also confine it but drops NSE.
  - The `/nmap-scan` playbook is embedded & reserved for the user (`disable-model-invocation`).
- **SQL injection testing** (`sqli_check`, planned)
  - Wraps an established scanner such as `sqlmap` rather than implementing payloads natively, & only against targets inside a user-only scope.
  - Restricts runs to detection & read-only fingerprinting: the DBMS, injectable parameters, & injection class. Refuses data extraction, OS shells, file read & write, & any stacked-query or out-of-band technique that changes state.
  - Needs a conservative default (low risk & level), request-rate limits, & a hard stop on the first confirmed finding unless the user widens it.
  - Open question: how to keep captured request data (cookies, tokens, & bodies) out of model history, since the redactor works on tool output, not on the request a scanner replays.
- **Web application penetration testing** (`builtin:web-pentest` composition, planned)
  - Groups the web-facing tools (Nuclei, the nmap & SQL injection tools above, & an HTTP-proxy or spider adapter such as ZAP) into one opt-in composition with its own approval wording & report skill (`/web-pentest`).
  - Walks the OWASP Top 10 & ASVS checks against an in-scope target, records what was tested & what was not, & maps findings to CWE & ATT&CK.
  - Exploit generation stays out of scope, as in Phase 5 Group 6: the skill names & locates a weakness & explains why it is reachable, & stops short of a working payload.
  - Open question: authenticated testing, because it means handing session credentials to a tool, which needs the same environment-only, scrubbed-output treatment as Nornir.
- **Operator mode** (`builtin:operator`, launched as `sift-code --self-owned`; built in `v0.9.1`)
  - One composition holding the `sec-triage`, `net-diag`, `sec-active`, & `net-change` tools together with the general tools (shell & file edits), for an owner who needs everything in one session.
  - `--self-owned` asks the user once at the terminal, before the session opens, for a name & a typed `yes`; the model never sees it.
  - A blank name or any other answer exits & records nothing. A record already on file is shown, not asked again. The `engagement_request` form is also available in the session.
  - Every risky action asks the user each time, & no approval mode answers.
  - An out-of-scope target needs a fresh acknowledgement the user can decline. Scope & the window still apply.
  - It is an explicit exception to the read-only & redaction posture of `sec-triage`: the model can write files & run commands. The ledger records what the host observed, not what a shell command did, & the docs say so.
  - Tools are listed statically in the cache-stable prefix. The composition's tool schemas measure 14,694 tokens against 4,765 for the default session, under a 20,000 ceiling in `internal/assembly/boot/sift_operator_effect_test.go`; the default session's budget & wire bytes are untouched.
  - Active defence (blocking addresses, killing processes, changing firewall rules) is not built here; the shell with per-command approval covers it.

- **Done when (each tool):** scope, approval, & sandbox-confinement tests pass; a `boot.Build` effect test shows the tool reaches the provider only for its composition; `make realbin` runs it against a canary target container; & the user guide gains a page for it.
- **Prerequisite:** the authorisation & scope model above, approved 2026-12-15 & built in `v0.9.1`, before the first new adapter.
- **Decided:** the shared engagement scope shipped in `v0.9.1` (Nornir excepted, as above).

### Future: Potential updates (Ideas, not committed)

Candidates only: none has a design review, an owner, or a release.
- Each must keep the default tool schema budget at zero, & register only for an opt-in composition or an on-demand skill.
- Each must keep the single static binary. Adapters follow the Phase 5 rules (typed arguments, workspace-confined paths, sandbox, sentinel errors).
- Nothing here sends data off the machine: the project carries no telemetry.

- **Windows event-log forensics:** EVTX parsing, with a Hayabusa or Chainsaw adapter run against Sigma rules. Pairs with `sigma_check` & `volatility_inspect`.
- **Offline network IDS:** Suricata or Zeek run over a pcap in the sandbox, then alert & log triage. Extends `pcap_inspect` & `tshark_inspect`.
- **Supply chain & IaC:** `osv-scanner`, `grype` or `syft`, & Terraform plan analysis (`checkov`) as a pre-change model for cloud, as Batfish is for networks.
- **Cloud posture, read-only:** Prowler or ScoutSuite adapters & IAM policy analysis over exported documents.
- **Live network diagnostics:** a TLS handshake checker, a DNS & DNSSEC checker, bounded ping, traceroute & mtr, & RPKI or BGP lookups, in pure Go. These send traffic, so each needs the active-scan scope & approval of Phase 5 Group 4. Offline certificate inspection already shipped as `cert_inspect`.
- **Disk forensics:** Sleuth Kit or plaso in a networkless container, following the Volatility pattern.
- **Keyed engagement ledger:** an HMAC key held outside the workspace so a rewritten ledger is detectable by more than a printed chain head. Needs a decision on where the key lives & how it is backed up.
- **Custom report templates & signing:** a user-supplied cover logo, brand colours & fonts, a custom section order, & a signed PDF. The four built-in templates (`classic`, `modern`, `midnight`, `mono`) already ship.
- **Sigma correlation rules & `near`:** `sigma_check` tests legacy `count`, `min`, `max`, `avg`, & `sum` aggregations but not `near` or the newer correlation rule format.

---

## Standard Verification Checklist (Before Opening Any PR)

```sh
make vet
make build
go test ./internal/tools/sift/... ./internal/safety/shellsafe/... ./internal/base/secrets/... \
        ./internal/contract/agentcomposition/... ./internal/contract/settings/... \
        ./internal/contract/tool/... ./internal/ext/skill/...
go test ./internal/assembly/boot -run "TestCompositionUnselectedAndStandardPreserveWireBytesAndLegacyStorage|TestEgressRedactorAutoActivationPolicy"
go test ./internal/tools/builtin -run "Budget"
make realbin   # when a change touches an external adapter; needs podman, uv & the network
```

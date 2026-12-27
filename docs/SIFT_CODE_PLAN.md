---
owner: "@wyn-cmd"
status: active
reviewed: 2026-12-17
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
- Uses whatever Batfish already answers on `127.0.0.1:<port>`. When nothing answers, it asks for a fresh `container_start` approval. No approval mode answers it, no session grant is offered, & a session with no approver (a headless run, say) gets `ErrBatfishApprovalRequired`.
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
- [x] **`sigma_check` tests legacy aggregations:** `count`, `min`, `max`, `avg`, & `sum`, with `by` & a `timeframe` sliding window. A rule whose events lack a parseable timestamp is reported as not tested instead of guessed.
- [x] **`sigma_check` tests legacy `near` & Sigma correlation rules:** `near a and not b` keeps events with the right neighbours inside the `timeframe`. `event_count`, `value_count`, `temporal`, & `temporal_ordered` use `group-by`, aliases, & `timespan`, & may sit in one file split by `---`.
- [x] **Correlation limits are reported, never guessed:** missing timestamps, an unresolved rule name, & an aggregation, `near`, or correlation as an input all read "not tested". `value_sum` & `value_avg` are tested, & `action: global` & `reset` collections merge into the documents after them; `repeat` is refused.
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
  - The record is host-wide user config, so a sub-agent inherits it. It adds no authority: a foreground sub-agent's call runs under its parent's context, so it reaches the parent's approvers & an out-of-scope target shows the user the same card, & it cannot edit the record.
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
  - **(done 2026-12-16)** A ledger entry now names the agent that made the call.
    - The agent loop stamps each tool call with its depth (`tool.WithCaller`, in `internal/contract/tool`, so a tool never imports the agent package).
    - Tool, authorisation & artifact entries carry `agent`: `root`, or `subagent:<depth>`. The label is inside the entry hash, so rewriting it breaks the chain.
    - An entry with no label was written before this, or by a call made outside an agent (a CLI call or a bare test).
    - Limits: sub-agents at the same depth are not told apart.
    - `sqli_check` now writes its artifact entry through `artifactFor(ctx, ...)`, so its entries are labelled too.
    - An older binary reads a labelled ledger as broken, since it drops the unknown key.
  - **(done 2026-12-16)** Sub-agents of the sift compositions use the composition's tools.
    - A plain session lends a sub-agent three tools (`read_file`, `write_file`, `bash`). A composition that selects its own tools now lends its own, & no more: `restrictChildComposition` still bounds the child.
    - The six sift compositions list `spawn_agents` & `read_subagent_result`. The `spawn_agents` text names the mode's tools only for a composition that selects them, so every other session's cached prefix is byte-identical.
    - A sub-agent never gets `spawn_agents`: the child hide-list spelled only the old `task` names, so with the mode's tools as the default a child could have started children up to `max_subagent_depth`.
    - Asking a sub-agent for tools it cannot have is now an error. Before, a list that matched none of the three read downstream as "every tool".
    - Approvals: a foreground sub-agent reaches its parent's approvers (tested), so scope, cards, the window & the ledger apply to it as to the root; its ledger entries read `subagent:<depth>`.
    - Limits: up to eight sub-agents run at once per call; the per-target cap below is what stops them piling onto one target.
    - Limits: a user composition that selects tools gets the same behaviour, & a background sub-agent's approvers were not tested.
  - **(done 2026-12-16)** A per-target cap on concurrent active scans.
    - `[sift.engagement] max_per_target`: 1 to 16, default 2, user-only like the rest of the record. Set with `sift-code engagement set max_per_target N`, cleared to the default with `clear`; a value outside 1 to 16 is refused.
    - It counts across every scanner (`nuclei_scan`, `nmap_scan`, `sqli_check`, `web_crawl`, `net_probe`, `prowler_scan`) & every agent, per resolved address, so two names for one machine or overlapping address lists share it.
    - `authoriseScan` takes the slot after the decision is granted & returns a release the scanner defers; a refusal is checked before anyone is asked, so a person is never prompted for a scan that cannot start.
    - A refusal carries `ErrScanTargetBusy` with how to change the limit, & the ledger records `target-busy`. The user sees the limit in `engagement status` & `doctor sift`.
    - Limits: it refuses rather than queues, so a model may have to retry; it counts scans inside one session, not a second sift-code process on the same machine.
- **What it does not give you:**
  - The ledger shows an entry edited, removed, or reordered. Each entry carries an HMAC made with a key held outside the workspace, & the host keeps a record of the last entry it wrote to each workspace, so a rewrite without the key, stripped MACs, & a truncated tail are all detected.
  - The key does not stop someone who holds it or can write the user state directory. A report prints the chain head & the keying state so it can be kept elsewhere & checked with `sift-code engagement verify CHAIN-HEAD`.
  - A model with workspace write access can still write other files in the workspace. The ledger records what the host observed, not what a shell command did to the filesystem.
  - It does not decide whether the user is entitled to test a target. `reference` & `authorised_by` make the user name that authority; they cannot prove it exists.
- **Shared scope:** `[sift.engagement] scope`, edited with `sift-code engagement scope list|add|remove`, is read by every active scanner (`nuclei_scan`, `nmap_scan`) beside its own list.
  - An "always allow" approval still adds to that scanner's own list only.
  - Nornir keeps its separate list, because its scope guards where credentials may go.
- **Upgrade note:** an install that runs Nuclei or nmap with an empty record is refused after this lands. The release notes say so.

---

### Release plan: everything ships as `v1.0.0` (Decided by the owner 2026-12-15)

The per-group release cadence of Phases 5 to 7 stops here. The items below are built one PR at a time, merged to `main` as each is finished, & **nothing is tagged until the last one lands**. `v1.0.0` is the first release after that.

**Rules for this stretch**
- One item, one branch (`feat/v1-<item>`), one PR. No bundling, so the sandbox change in item 3 gets its own `review` & `security_review`.
- An item is done only when it meets its own "Done when" line in the section it came from, `make check` is clean, & the Standard Verification Checklist passes.
- No item raises the default tool schema budget. Each registers only for an opt-in composition or an on-demand skill.
- Items run in the order below. The next one does not start until the previous PR is merged, except where marked independent.
- No version tag, release notes, or `SIFT_RELEASE.md` entry before `v1.0.0`. Each PR adds its notes to the `v1.0.0` draft instead.

**Bug & issue capture, along the way**
- Every PR runs `/code-review` before it opens, & `/security-review` when it touches a `sensitive:` path or an active adapter.
- A defect found in earlier work is logged in the table below the moment it is seen, with the PR that found it. Fix it in the finding PR only when the fix is small & on the same files; otherwise it gets its own `fix/v1-<n>` branch.
- An item that is built, merged, & later shown wrong is reopened here, not silently patched.
- A final bug review of the whole `v1.0.0` surface runs before the tag: every row below closed or deliberately deferred with a reason.

| # | Found in | Where | What | Status |
| --- | --- | --- | --- | --- |
| 1 | item 2 (`builtin:web-pentest`) | `internal/contract/config/sift.go` `cloneSift` | `[sift.zap] scope` was not actually user-only: `cloneSift` deep-cloned every other scanner's scope slice but not Zap's, so the held user snapshot aliased the project-merged struct's backing array & a project file's wider scope silently won. Found by a new parity test before merge. | Fixed in the same PR |
| 2 | item 2 (`builtin:web-pentest`) | `internal/contract/config/sift.go` `SiftConfig.ScanScope` | Missing a `"web_crawl"` case, so "always allow" on a `web_crawl` approval card would have failed with "web_crawl has no scan scope" instead of adding the target to `[sift.zap] scope`. Found by a new end-to-end approval test before merge. | Fixed in the same PR |
| 3 | item 2 (`builtin:web-pentest`) | `internal/session/control/active_scan_approval.go` `rememberScanTarget` | Pre-existing, not introduced here. The human-readable "rule" text it builds (`"sift." + strings.TrimSuffix(scanner, "_scan") + ".scope += " + target`) renders `sift.sqli_check.scope` for `sqli_check` & `sift.web_crawl.scope` for `web_crawl`, neither of which is the real section (`sift.sqli`/`sift.zap`). Cosmetic only, since `ScanScope` itself resolves correctly, but worth a follow-up so the card shown to the user says the real key. | Fixed in the same PR. `config.ScanScopeKey` names the real section, so every active tool's card says the key a person edits (`sift.netprobe.scope` too) |
| 4 | item 3 (kernel-level nmap confinement) | `internal/tools/sift/nmap_scan.go` | Initial `cloneSift`-style risk did not recur here, but the design had to be re-verified against the real `nmap` binary before coding: `--proxies` turned out to support only SOCKS4/HTTP, never raw port probes directly, & service/version detection fails silently (`PROXY ERROR`) rather than refuses cleanly when forced through one. Found during the real-binary verification pass before any sandbox code was written, not after. | Resolved: `service_version`/`scripts` now refuse up front (`ErrNmapVersionNeedsHostNetwork`) instead of returning an empty result |
| 5 | item 12 (Sigma) | `internal/tools/sift/sigma_check.go` | `parseSigma` read only the first YAML document of a rule file, so a second rule or a correlation placed after `---` was silently ignored. Correlation rules need several documents, so every document is parsed now. | Fixed in the same PR |
| 6 | item 6 (supply chain) | `checkov_scan` | Checkov exits 0 with an empty failed list for a file it cannot parse, so a broken Terraform file reads as a clean run. Found against the real binary. The result now carries a `WARNING` with the unparsed count. | Resolved in the adapter |
| 7 | item 6 (supply chain) | `osv_scan` | osv-scanner runs Go call analysis (`govulncheck`) by default, which invokes the Go toolchain & writes a build cache inside the database folder. The adapter passes `--no-call-analysis go` & `--no-resolve`, so a scan only reads lockfiles. Found against the real binary. | Resolved in the adapter |
| 8 | item 6 (supply chain) | `osv_scan` | An offline scan with no cached database exits 127 with an empty `results` list on stdout. The adapter decides by exit code, never by wording, & returns `ErrOSVNoDatabase` instead of rendering "0 vulnerabilities". | Resolved in the adapter |
| 9 | item 4 (EVTX) | `internal/tools/sift/evtx_hunt.go` | Hayabusa 4.5.2 no longer has the `json-timeline` subcommand; it is `dfir-timeline`. The older name would have failed on every run, which only running the downloaded binary showed. The adapter uses `dfir-timeline` & the guide names the version it was checked against. | Resolved in the adapter |
| 10 | item 4 (EVTX) | `internal/tools/sift/evtx_hunt.go` | The first cut ran Hayabusa with the host's default sandbox network setting although it reads files only. Found in review, not by a failure. `suricata_pcap` & `zeek_pcap` were written with `Network = false` from the start; `evtx_hunt` now matches. | Fixed in the same PR |
| 11 | item 5 (IDS) | `internal/tools/sift/suricata_pcap.go` | Suricata exits 0 for a file that is not a capture, so the exit code cannot say the run failed. The adapter reads the packet count of the final `stats` event instead, & zero packets returns `ErrScannerOutput`. Found against Suricata 7.0.10. | Resolved in the adapter |
| 12 | item 5 (IDS) | `internal/tools/sift/realbin_ids_test.go` | The shared `writePcap` fixture holds one mid-stream TCP packet with no handshake, so Suricata builds no HTTP session & an `alert http` rule never fires. The real-binary test uses a packet-level `content` rule. Not an adapter defect; recorded so no one changes the adapter to chase it. | Test fixture limit |
| 13 | item 10 (keyed ledger) | `internal/tools/sift/engagement_key.go` | A MAC kept out of the entry hash (so old ledgers still verify) cannot show that MACs were stripped: with every MAC removed the chain & the witness head both still matched, & the ledger read as a legacy unkeyed one. Found by a test written for exactly that attack. The witness now records the last entry's MAC as well. | Fixed in the same PR |
| 14 | item 10 (keyed ledger) | `internal/tools/sift/engagement_key.go` | The first design held the key directory in one process-wide variable, so a later session or test appended to a stale directory. It is now set per workspace root. | Fixed in the same PR |
| 15 | item 11 (brand) | `internal/tools/sift/report_brand.go` | Setting the brand colour as both `Primary` & `Accent` made the classification line & the cover labels the same colour as the band or block behind them, so they vanished from the `modern` & `midnight` covers. No test failed; rendering the PDF covers to images showed it. `Accent` now takes a contrasting tint on those covers, & a test holds the contrast. | Fixed in the same PR |
| 16 | item 11 (brand) | `internal/tools/sift/report_logo.go` | The PDF writer has no soft mask, so a transparent PNG is flattened onto white: on a coloured cover a logo with a transparent or white background shows as a white box. Documented, not fixed; the user picks `classic` or a logo made for a dark background. | Known limit, documented |
| 17 | item 11 (signing) | `internal/tools/sift/report_sign.go` | A signature file carries its own public key, so checking against that key alone proves nothing: anyone can re-sign an edited report with a fresh key. `VerifyReport` trusts only a key the reader passes or this machine's own, & the CLI says NOT TRUSTED otherwise. | Resolved by design |
| 18 | item 10 (keyed ledger) | `internal/assembly/boot/boot_test.go` | Putting the engagement directory on the sandbox deny-read list changed `RuntimeForbidReadRoots`, & a boot test that spells out the host secrets by hand failed. The targeted runs after item 10 skipped it; the wide suite caught it. The test now lists the directory. | Fixed in the same PR |
| 19 | item 8 (`net_probe` TLS) | `internal/tools/sift/net_probe_tls.go` | The first run against real OpenSSL printed six `[high]` lines for suites Go only classes as insecure; the stub-server unit test had passed. Findings are now grouped per version & class: broken is high, no forward secrecy is medium, Go-insecure is low. | Fixed in the same PR |
| 20 | item 8 (`net_probe` DNS) | `internal/tools/sift/net_probe_dns.go` | A null MX (`0 .`, meaning the domain accepts no mail) printed as an empty host. A real query for example.com showed it; the fake DNS server had not. It now reads as accepting no mail. | Fixed in the same PR |
| 21 | item 8 (real-binary test) | `internal/tools/sift/realbin_netprobe_test.go` | I wrote the expected number of suites without forward secrecy from memory of an earlier run ("4"); the real run says 5. The test now pins the class line. The count belongs to OpenSSL 4.0.4's default suite list & may need updating when the binary changes. | Fixed, version-bound |
| 22 | item 2 (docs) | `docs/guide/*`, `docs/zh-CN/guide/*` | `web_crawl`, `builtin:web-pentest` & `sift-code zap` had no user-guide page, though item 2 was recorded as done. Found while writing item 8's pages. Both languages now carry the tool entry, the mode section, the settings rows & search entries. | Fixed in the same PR |
| 23 | guide pages | `docs/guide/index.html`, `modes.html`, `safety.html`, `skills.html`, `search-index.js` | Counts had outrun the modes: "four hardened modes", "30 tools" & "22 skills". Recounted from the code: five hardened compositions (`IsHardenedBuiltin`), 40 sift tools across them & `operator`, 23 skills. The page also said redaction was on in the hardened modes only; `operator` redacts too. `/web-pentest` was missing from the skills page, & `sqli_check` from the search index. | Fixed in the same PR |
| 24 | item 8 (`net_probe` DNS) | `internal/tools/sift/net_probe_dns.go` | Against a real validating resolver, a zone whose DNSSEC is broken (`dnssec-failed.org`) came back SERVFAIL for every lookup, & the report read it as an empty zone: "NS (0): none" & "the zone has no DNSKEY". A refusal is not an empty answer. Lookups are now judged by response code: a zone refused at its SOA gets its own result, a failed DNSKEY or DS lookup reads "DNSSEC: unknown", & the cause is named only as far as the evidence goes. The fake server could not show it. | Fixed in the same PR |
| 25 | guide pages (audit) | `README*.md`, `docs/guide/{safety,cli,configuration,workflows}.html` & zh-CN | After findings 22 & 23 I audited every page against the code. The README still called `sec-active` Nuclei-only & said `nmap_scan` always needs the host network; `safety` said the same of nmap; no page listed the `sqli`, `zap` or `netprobe` commands or their config sections; `configuration` (zh-CN) said "three groups" & named two; no workflow covered a web test. All now match, with a web-pentest workflow added. An earlier claim that the guide was updated for items 1 to 3 had not been checked against the pages. | Fixed in the same PR |
| 26 | item 9 (evidence permissions) | `internal/tools/sift/forensic_container.go` | An evidence file with mode 0600 failed inside the container with "Permission denied": rootless podman, the default, maps the image's uid 1000 to an unrelated host uid. Found against the real Sleuth Kit image; `volatility_inspect` had the same defect. `withContainerUser` now passes the host uid:gid (plus `--userns keep-id` on podman) & all three container tools use it. Checked with a real 0600 file. | Fixed; rootless Docker still open |
| 27 | item 9 (plaso log path) | `internal/tools/sift/plaso_timeline.go` | `log2timeline` logs a "Terminating process" warning at the end of a run, & with the root file system read-only it tried to open its default log under `/home/ubuntu` & aborted the whole run. It did so intermittently: the first run passed & the second failed. Both stages now take `--logfile` under the tmpfs. | Fixed |
| 28 | item 9 (plaso output) | `internal/tools/sift/plaso_timeline.go` | `psort` refuses to write to an existing path, so `-w /dev/stdout` fails with "Output file already exists". The script now writes `/tmp/out.csv` & prints it, in the compact `dynamic` CSV format: JSON lines would reach the 16 MiB output cap on a large disk. | Fixed |
| 29 | item 9 (duplicated container code) | `internal/tools/sift/forensic_container.go` | Volatility, Batfish & the web crawler each carried their own runtime lookup, evidence-path confinement, container runner & image build, & the new tools needed them again. The shared parts now live in `forensic_container.go` & `volatility_inspect.go` calls them (75 lines shorter, its tests unchanged). `batfish_container.go` & `web_crawl_container.go` still keep their own copies. | Partly fixed; remainder deliberately deferred (a standing Batfish service & a one-shot `--rm` ZAP scan have distinct lifecycles; runtime lookup, label & memory validation are now shared) |
| 30 | item 7 (egress proxy token) | `internal/tools/sift/prowler_run.py` | `botocore` drops a proxy user name that has no password, so the egress token never reached the proxy & every refusal was recorded under an empty token: the "scope proxy refused: <host>" hint in a failure would have been empty. The allow-list itself never depended on the token, so confinement was not affected. Found by the real-image confinement test, which saw the refusal under no token. The token now travels as `user:x`. |
| 31 | item 7 (approval card) | `internal/session/control/active_scan_approval.go`, `internal/base/i18n` | The card for a scan that names no address & no rate read "at up to 0 requests per second" & "()", which misleads a security decision. The wording is now chosen from the request's shape, with an account-audit text in all three languages. |
| 32 | item 7 (pinned image) | `internal/tools/sift/prowler_container.go` | The first digest I pinned was the amd64 manifest, so an arm64 host would have failed to pull. It is now the multi-arch index digest, checked against the registry's own index & by pulling it. |
| 33 | item 7 (own tests) | `internal/tools/sift/prowler_scan_test.go` | Eight error cases failed first run because the test wanted the sentinel text &, for the proxy refusal, an exact message. The error type now keeps its identity (`errors.Is`) while showing scrubbed text, & the test reads types, not wording. |
| 34 | ledger agent identity | `internal/tools/sift/*_scan.go`, `report_export.go`, `pentest_report.go` | Five `save` helpers wrote artifact entries with no context to read the agent from. Each now takes the call's context & uses `artifactFor`; the old `artifact()` stays for `sqli_check`, whose files belong to another agent's in-flight work. |
| 35 | sub-agent tools | `runtime/agent/child_registry.go` | The child hide-list named only `task`-era tools, so `spawn_agents` was not hidden; found by an effect test once a composition's tools became the child default. Added, & pinned to the real constant. |
| 36 | sub-agent tools | `runtime/delegation/runner.go` | A `tools` list matching none of the three read downstream as an empty allowlist, which means every parent tool. It is now an error. |
| 37 | plan | `docs/SIFT_CODE_PLAN.md` | Two lines said a sub-agent has no active-scan or container-start approver. A probe agent run showed it inherits its parent's; the lines are corrected. |
| 38 | cleanup | `internal/tools/sift/*_scan.go`, `boot`, `cli` | Six scanners repeated the scope lookup & five the rate clamp; boot & the CLI each built `EngagementSettings` by hand, & the CLI copy had dropped the scope clone. Now `scopeOf`, `clampRate` & `boot.EngagementSettingsFrom`. |
| 39 | final bug review | `internal/ext/skill/builtin_embed.go` | Embedded built-in skills parsed `disable-model-invocation` & `user-invocable` but never `invocation:`, so the user-only slash playbooks counted as auto: they leaked into every model listing & pushed the 37-skill index past the 4,000-character cap, which replaced every description with names only. Found by `TestEffectGatedSkill*` in `internal/assembly/boot`. `skillFromEmbedded` now parses `invocation`, & a direct test holds the manual built-ins out of the listing. | Fixed in the same pass |

**Order of work**

*A. Planned active-testing tools*
1. `sqli_check`: see Future: Active testing.
2. `builtin:web-pentest`: depends on 1. Design settled 2026-12-15, see Future: Active testing.
3. Kernel-level nmap confinement for the port scan itself: done 2026-12-15, Linux only (macOS/Windows deferred, documented gap). See Future: Active testing.

*B. Unscheduled ideas, promoted to committed for `v1.0.0`*
4. Windows event-log forensics (EVTX, Hayabusa or Chainsaw). `evtx_hunt` (Hayabusa v4.5.2) done 2026-12-16 & checked against the real binary; Chainsaw not built.
5. Offline network IDS (Suricata or Zeek over a pcap). `suricata_pcap` (Suricata 7.0.10) & `zeek_pcap` (Zeek 9.0.2) done 2026-12-16, both checked against the real binaries under the real bwrap sandbox with the network denied.
6. Supply chain & IaC scanners (`osv-scanner`, `grype` or `syft`, `checkov`). `osv_scan` & `checkov_scan` done 2026-12-15, both read-only members of `sec-triage` & `operator`; `grype`/`syft` not built, since `osv_scan` & `trivy_scan` already cover dependency CVEs & `trivy_scan mode=sbom` the inventory.
7. Cloud posture, read-only (Prowler or ScoutSuite, IAM policy analysis). Done 2026-12-16: `iam_policy_check` (pure Go, no credentials) & `prowler_scan` (Prowler 5.55.0, AWS only), a member of `sec-active` & `operator`. ScoutSuite not built.
  - Design: the Prowler image (pinned by multi-arch index digest) runs with `--network none`, `--read-only`, no capabilities & the host user mapped in. Its only route out is a bind-mounted unix socket to a host `egress.Proxy` that admits `*.amazonaws.com` & `*.api.aws`; a script inside relays loopback to the socket.
  - Credentials come from the environment (`SIFT_AWS_ACCESS_KEY_ID`, `SIFT_AWS_SECRET_ACCESS_KEY`, optional `SIFT_AWS_SESSION_TOKEN`; names changeable in `[sift.cloud]`).
  - They reach the container only through the runtime client's environment & are scrubbed from every error. The model never types or sees them, as decided for `sqli_check`.
  - Before auditing, the script calls STS `GetCallerIdentity` & refuses a different account than the approved one (exit 10) or root credentials (exit 12). Exit codes 10 to 14 are read structurally by the host; a test holds the Go & Python constants equal.
  - Scope & approval: the entry is `aws:<12-digit account>`, so an account id never matches a host. It goes through `authoriseScan` like the other active tools, with `sift-code cloud scope add|list|remove`.
  - Never passed: `--push-to-cloud`, `--fixer`, `--security-hub`, `--output-bucket*`, `--slack`, `--shodan`, `--checks-folder`, `--profile`, `--role`, `--scan-secrets-validate`. Regions, services, severities & check ids are allow-listed; China, GovCloud & ISO partitions are refused.
  - The raw OCSF record & each resource's data never leave the container: only check id, severity, service, title, ARN, region & detail are projected, & compliance maps are dropped. The projected result is saved to `.sift/scans/prowler-<time>.json` (0600) & recorded as ledger evidence.
  - Limits: AWS only (Azure, GCP & Kubernetes not built, since none can be checked without credentials); Linux only (the socket mount needs a shared kernel); the image is about 3.4 GB; the proxy admits every AWS API domain, not only the approved account's.
  - Verification: no live AWS account was available, so a first audit against a real account is still owed. What ran instead:
    - A real audit against a mock AWS (moto) under the production hardening: 45 findings from a seeded wildcard-admin policy, an MFA-less console user & a bucket.
    - The confinement, against AWS's real sign-in service with fake keys: AWS answered `InvalidClientTokenId`, & a non-AWS host & a direct connection were refused.
  - Budget: `builtin:operator` is 19,843 tokens against the 25,000 ceiling (the tool costs about 400, the two sub-agent tools about 590). `web-pentest` is 8,620 of its 9,000.
8. Live network diagnostics (TLS, DNS & DNSSEC, ping, traceroute & mtr, RPKI or BGP). `net_probe` (`check=tls|dns|tcp_ping`) done 2026-12-16 in pure Go, under the same scope & approval as the other active tools, checked against real OpenSSL & a real resolver.
   - Extended 2026-12-16: `check=icmp|traceroute|mtr` run installed binaries under the OS sandbox after the user-only `[sift.netprobe] host_network` opt-in (`sift-code netprobe network on`).
   - `check=dnssec` validates the chain with `delv`; `check=axfr` attempts a zone transfer only after a fresh user approval; `check=rpki|bgp` query RIPE Stat with fresh acknowledgement that the queried prefix leaves the machine.
   - Private LAN ranges, loopback, link-local & metadata targets work when explicitly scoped by the user or approved on the card; only unspecified and multicast addresses stay refused.
9. Disk forensics (Sleuth Kit & plaso in networkless containers). Done 2026-12-16: `disk_inspect` (`img_stat`, `mmls`, `fsstat`, `fls`, `istat`, `icat`) & `plaso_timeline`, both read-only members of `sec-triage` & `operator`, checked against the real images with real disk images.
10. Keyed engagement ledger. Done 2026-12-16: an HMAC key in the user state directory (`engagement/ledger.key`, 0600) outside every workspace, with `sift-code engagement key status|export|import|forget`. Key custody was your decision (file, not OS keychain).
11. Custom report templates & signing. Done 2026-12-16: user-only brand settings (`report_colour`, `report_font`, `report_logo`, `report_sections`) over any built-in template, & detached Ed25519 report signing (`engagement sign`, `verify-report`, `key public`).
12. Sigma `near` & correlation rules. Done 2026-12-15.

*C. Plugin packages & extensions* (see Future: Plugin packages; built 2026-12-16). Reasonix packages install unchanged, per user, with confirmation, sandboxing, and ledger records.

*D. Release*
13. Final bug review, user guide pages for every new tool, migration notes, then tag `v1.0.0`. Done through the review & notes (2026-12-17): finding #39 fixed; guide pages, search indexes, `SIFT_RELEASE.md` v1.0.0 notes, & bilingual upgrade notes are ready. Commit/PR/tag are left to the maintainer's release prompt.

**Open before work starts on each item:** every item still needs the design questions its section lists answered by the owner (for example, how `sqli_check` keeps captured request data out of model history). Those are asked at the start of the item, one at a time, & the answer is recorded in the item's section.

---

### Future: Plugin packages & extensions (Built for `v1.0.0`, item C; 2026-12-16)

- **Goal:** install & run plugin packages under sift-code's own branding, trust, & sandbox rules, with Reasonix packages working unchanged, so that the existing Reasonix plugin ecosystem is available here.
- **Owner decisions (2026-12-16):**
  - Packages install **per user** in the state directory only; a workspace file cannot name or add one.
  - A package's MCP servers and extensions run under the same OS-sandbox spec as sift tool adapters; on Windows they run as trusted host processes with a clear warning and no write-confinement claim.
  - Updates show the change plan with old/new version and digest and require confirmation; URL sources must be pinned by digest or explicitly pinned once at install; removals show the package plan and require confirmation.

**What a package is**
- One folder or archive that bundles any mix of skills, agents, commands, MCP servers, & Manifest v2 extensions. One kind or all of them is valid.
- Code extensions built with the Go SDK (`sdk/go`) are part of the same goal.
- The manifest formats are the ones already parsed in `internal/ext/pluginpkg`: `reasonix-plugin.json` (`apiVersion` `reasonix.io/plugin/v2`), `.codex-plugin/plugin.json`, & `.claude-plugin/plugin.json`.
- sift-code adds no manifest of its own. Anything sift-specific is an optional field, & a package without it must still install.

**Reasonix compatibility (the main requirement)**
- A package written for Reasonix installs & loads in sift-code with no edits. The parser, the plan/apply installer (`internal/ext/installsource`), & the `install_source` tool are inherited from the fork, so the work is to prove it, not to rewrite it.
- Acceptance: a corpus of real Reasonix packages (skills only, MCP only, agents, a Manifest v2 extension, & a Claude- or Codex-style one) as test fixtures, each installed through the real assembly. A manifest field sift-code cannot honour is reported by name in the plan, never dropped silently.
- Where sift-code must differ (a trust rule, a sandbox, a removed market), the difference is shown in the install plan so that a Reasonix author can see why.

**Installing from a package on the machine**
- The user can hand sift-code a path or archive, or ask it in chat ("install the package at ~/Downloads/foo"). The model calls `install_source`, whose first phase only resolves the source into a plan & writes nothing.
- The user must confirm before anything is written. The confirmation is a pop-up or selector, never a line of chat text, & it shows what the user needs to judge that it is the right package:
  - The package name, version, & where it came from (the resolved local path, or the URL).
  - A content digest, so that what is approved is the exact plan & never only the text shown (`installsource` already derives `planId` from the full plan).
  - An inventory: the counts & names of its skills, agents, commands, MCP servers, & extensions.
  - Every high-risk action in full: a resident process, a lifecycle hook, an external server, a credential it asks for, a network endpoint.
- Declining installs nothing. Approving installs only the plan that was shown; a changed source or a changed plan asks again.
- High-risk self-extension stays a human decision under every approval mode, including YOLO (`internal/safety/permission/install_source.go` already holds this line; the work is to confirm it & to test it).

**Trust, sandbox, & the ledger**
- A package's MCP servers & extensions run under the OS sandbox where the platform has one, & their output is redacted before LLM egress, like every other sift tool.
- Package tools never enter a hardened composition (`sec-triage`, `sec-active`, `web-pentest`, `net-diag`, `net-change`, `operator`) on their own. They load only in a composition the user opts into, so the schema budgets & the read-only guarantees stay true.
- An install, update, or removal is an engagement-ledger event. A package tool call is recorded with the package that supplied it.
- No online marketplace ships in `v1.0.0`. The upstream Studio market is removed; sources are a local path, an archive, or a URL the user gives.

**Decisions recorded (2026-12-16):** per-user state-directory installs only; OS-sandbox spec shared with sift adapters (Windows trusted-host warning); updates/removals confirmed with change plan and old/new digest, URL source digest pinning required or explicitly confirmed once.

**Status & done when**
- **Status (2026-12-16):** built.
  - Reasonix and Claude/Codex-style manifests install unchanged per user through `install_source`, the CLI, and `serve`.
  - The confirmation card (TUI approval panel, `serve` plan JSON, ACP permission content/`_meta`) shows name, version, source, digest, inventory, and high-risk actions.
  - Updates show previous/new version and digest; package removals are two-phase for the model.
- Package stdio MCP servers and Manifest v2 runtime sidecars run under the OS sandbox spec; a Windows warning is emitted because Windows confines no existing-file writes.
- Package skills, commands, hooks, MCP servers and extensions are excluded from inherited resources in the six sift compositions, while the default and explicitly selecting user compositions load them.
- Install, update and removal are `package` ledger entries; package-supplied tool calls carry the supplying package. `doctor capabilities` lists installed packages, and `docs/guide/plugins.html` / `docs/zh-CN/guide/plugins.html` document them.
- Tested by `TestEffectPluginCompatibilityCorpusAndCompositionIsolation`, `TestPackageToolCallRecordedWithPackage`, the install-source preview/update/removal tests, the TUI/ACP preview tests, and the existing SDK/SDK-tool effect tests.
- Limits: a package link-mode install relies on its source staying in place; the Windows runtime/MCP path has no OS write confinement; a background sub-agent's package tool calls are attributed by the same package callback where wired.
- `EXTENSIONS.md`, `EXTENSION_PROTOCOL.md`, & `EXTENSION_RUNTIME_V2*.md` stay as developer reference, because the protocol generator, the SDK, & their tests read them.

---

### Future: Active testing & offensive-security tools (Built for `v1.0.0`, items 1 to 3)

Three candidates for authorised testing. Each follows the Nuclei precedent in Phase 5 Group 4.
- A user-only scope list, & a fresh approval for any target outside it.
- OS-sandbox egress confinement, typed arguments, & redaction before LLM egress.
- No place in the default tool schema budget: each registers only for an opt-in composition.

- **Nmap scripts** (`nmap_scan`, `sec-active`, shipped in `v0.9.0`)
  - A TCP connect scan with typed ports, an allow-list of NSE scripts, & XML parsing; the full XML is saved under `.sift/scans/`. Verified against the real binary with `make realbin`: open port, service version, `http-title` output, & a closed port.
  - It allows the `safe`, `default`, `discovery`, & `version` categories & refuses `dos`, `brute`, `exploit`, `intrusive`, `fuzzer`, `malware`, `external`, & `broadcast`. Script names are checked against `script.db`; script arguments are never accepted.
  - It reuses the Nuclei scope pattern (`[sift.nmap] scope`), per-scanner approval, the testing window, the ledger, rate limits, & a bounded timeout. Targets are single hosts resolved by the host; loopback, link-local & metadata addresses are allowed only when the user scopes or approves them.
  - **Kernel-level confinement for the port scan itself: done, 2026-12-15, Linux only.** `nmap --proxies` relays only HTTP/SOCKS4; `-sT`'s own port probes carry a raw IP & port in-band over SOCKS4, which an HTTP-layer proxy cannot speak, so the earlier egress proxy left every port reading `filtered`.
  - Verified against the real binary (`nmap 7.92`, not a mock): a SOCKS4 relay on loopback correctly surfaced open, closed, & filtered exactly as a direct scan would, for real listening & non-listening ports & an unroutable address.
  - `egress.Socks4Proxy` (`internal/safety/egress/socks4.go`) is that relay: it decides by literal IP, since SOCKS4 carries no name, & satisfies `sandbox.EgressRoute` as-is.
  - So no sandbox-package change was needed at all. The existing bwrap network-namespace bridge, built for Nuclei's HTTP proxy, already relays arbitrary bytes.
  - `nmap_scan` now runs every plain port scan this way by default: `spec.Network, spec.Egress = true, socks4Proxy`, `--proxies socks4://127.0.0.1:<port>`, the namespace otherwise shut. No user opt-in is needed for a port scan alone.
  - **Verified gap, Linux only: service/version detection & scripts do not work through `--proxies`.** Confirmed against the real binary: `nmap -sV` through a real SOCKS4 relay logs `Got nsock CONNECT response with status PROXY ERROR - aborting this service` & silently returns an empty/`tcpwrapped` result.
  - This is nmap's own documented proxy support ("only TCP connect scan supports proxying"), not a defect in the relay.
  - `nmap_scan` refuses `service_version` & `scripts` up front with `ErrNmapVersionNeedsHostNetwork` when host-network is off, rather than return a misleading empty result; the host-network opt-in (`sift-code nmap network on`, `[sift.nmap] host_network`) still exists for those, unchanged from before.
  - **Not done, documented gap, deferred to future work:** macOS & Windows. Linux's bwrap network namespace is what made this possible without touching `internal/safety/sandbox`.
  - macOS Seatbelt's `(deny network*)` is all-or-nothing (REASONIX.md's Trust domain section already names this), & Windows enforces no network confinement today.
  - On those platforms `nmap_scan` still needs the host-network opt-in for every scan, port-only included. This gap is also recorded in the user guide (`docs/guide/tools-active.html`, `docs/zh-CN/guide/tools-active.html`).
  - The `/nmap-scan` playbook is embedded & reserved for the user (`disable-model-invocation`).
- **SQL injection testing** (`sqli_check`, built on `feat/v1-sqli`; PR pending)
  - Wraps `sqlmap` rather than implementing payloads natively, in `builtin:sec-active` & `builtin:operator`.
  - User-only `[sift.sqli]` holds the scope list & rate limit (default 5 requests/s, max 100); the shared engagement scope, authorisation record, testing window, ledger, & per-scanner approval all apply.
  - **Owner decision (2026-12-15): full SQLi attack mode.** Detection & read-only fingerprinting remain the default (`action: detect`), while enumeration, dump, SQL query, OS command, & remote file read/write actions are also available.
  - Every attack action requires a fresh person approval even when the target is in scope; approval modes cannot answer it.
  - Traffic is confined to the approved target through the egress proxy with one thread, a rate limit, & workspace-confined local files; results are saved under `.sift/scans/`.
  - **Owner decision (2026-12-15): captured request data uses a workspace request file.** The model may pass `request_file` (workspace-relative), and the host reads it to derive the scope host & replay it with `-r`.
  - Sensitive header, cookie, & body values from the file are replaced before output is returned or saved, so they do not enter model history; the file itself remains readable through workspace tools as accepted by the owner.
  - Managed with `sift-code sqli status|scope list|scope add|scope remove`; `doctor sift` reports the scope, rate limit, & confinement availability.
- **Web application penetration testing** (`builtin:web-pentest` composition; design settled by the owner 2026-12-15, item 2 of the `v1.0.0` release plan below)
  - Groups a new `web_crawl` tool with the read-only triage tools into one opt-in composition, distinct from `sec-active`.
  - Its own persona walks the OWASP Top 10 & ASVS checks against an in-scope target, records what was tested & what was not (not only findings), & maps each finding to CWE & ATT&CK through `report_export`/`pentest_report` as the other active tools already do.
  - It does **not** also carry `nuclei_scan`, `nmap_scan`, or `sqli_check`: `TestActiveToolsStayInTheirOwnComposition` (added in `v0.9.1`) holds each active tool to exactly one composition besides `operator`.
  - So `web-pentest`'s own persona tells the user to restart in `builtin:sec-active` for those, the same cross-reference `sec-triage` & `net-diag` already give.
  - `web_crawl` is its own tool in its own composition (plus `operator`), the same shape as `nornir_change`'s relationship to `net-change`.
  - `/web-pentest` is embedded & reserved for the user (`disable-model-invocation`), same as `/pentest-report` & `/nmap-scan`: the model never sees it in its listing, only a typed `/web-pentest` starts it.
  - Exploit generation stays out of scope, as in Phase 5 Group 6: the skill names & locates a weakness & explains why it is reachable, & stops short of a working payload.
  - **Authenticated testing is resolved, not open:** it reuses `sqli_check`'s own answer rather than Nornir's.
  - `web_crawl` takes the same `request_file` argument `sqli_check` does: a workspace-relative raw HTTP request the user prepares, holding the `Host`, any headers, & a body.
  - The host alone parses it, pulls every sensitive value (cookie values, `Authorization`/`Proxy-Authorization` & anything named `token`/`key`/`secret`/`session`/`pass`, body field values) into a redaction set.
  - It replaces each one with `[REQUEST DATA REDACTED]` in everything the tool returns, before the model ever sees it. The model drives target, scope, & what to crawl; it never sees the credential bytes themselves.
  - **This parser is shared, not duplicated:** `sqli_check`'s `sqli_request.go` is lifted into a composition-agnostic helper (`internal/tools/sift/request_file.go`) once `sqli_check`'s own PR lands, & `web_crawl` calls that helper rather than carrying a second copy.
  - Until that PR merges, `web_crawl`'s first pass carries its own copy of the same logic so this item is not blocked on another agent's in-flight file, & the unification is a named follow-up, not a thing quietly left to drift.
  - **`web_crawl`'s backend is chosen by the host, never the model**, in this order, so the tool is one tool with one schema regardless of what the host finds.
  - Every backend runs once per call, the same shape as every other scanner adapter here (`nuclei_scan`, `trivy_scan`): no persistent daemon the host has to manage across calls.
    1. A ZAP command on `PATH` (`zap.sh`, `zap-baseline.py`, `owasp-zap`) is detected, then its `--version`/`-h` output is read before anything runs, never executed blind, & run once as a baseline scan under the same OS sandbox spec every scanner adapter uses.
    2. Not on `PATH`: the host checks for a usable container runtime (podman, else docker) & asks the same `tool.ContainerStartApprover` gate Batfish uses, naming the pinned ZAP image, before pulling or running anything.
       - No approval mode answers it; a session with no approver gets `ErrZapApprovalRequired`, mirroring `ErrBatfishApprovalRequired`.
       - Approved, it runs the same one-shot baseline scan inside that container, `--rm` after.
    3. Declined, no runtime, or the run fails: the tool falls back to a pure-Go crawler built here, automatically, same call, same schema.
       - The crawler covers endpoint inventory & a security-header/cookie-flag audit; it is not a claim of OWASP Top 10 coverage, only ZAP's baseline scan is.
       - The tool result states which backend answered, never asks the model to pick.
  - **The ZAP container** follows the Batfish shape where it can: an official ZAP image pinned by digest, `--rm`, `--cap-drop ALL`, `no-new-privileges`, a memory limit, & the label `io.sift-code.managed=zap`.
  - It still needs one read-write mount for the single report file the baseline script writes (a fresh per-run temp directory outside the workspace, removed after); that is the one narrow exception to "no host mounts" in this section, & is named here rather than left implicit.
  - `sift-code zap status` reports what `doctor sift` already shows: the `PATH` binary if any, the container runtime if any, & the configured scope. There is no running container to stop between calls, so there is no `zap stop`.
  - User-only `[sift.zap]` holds `runtime` & `memory`.
  - **Network confinement carries the same open gap as the nmap container case (item 3):** the container backend runs on the container's own network, not through the sift egress proxy the host-binary path still can be wrapped in. Closing it is the same primitive item 3 is asking for, not a second one.
  - **Scope & authorisation** reuse the shared engagement model exactly: `web_crawl` reads `[sift.engagement] scope` plus its own per-tool scope list, asks fresh approval for anything outside it, refuses outside the testing window.
  - It is refused before any of that with no recorded engagement authorisation. Those are the same checks `nuclei_scan` & `nmap_scan` already apply, not a new approval path.
  - **Schema budget, measured:** `builtin:web-pentest`'s own tool schemas (the read-only triage tools plus `web_crawl`, without `nuclei_scan`, `nmap_scan` or `sqli_check` per the one-owner rule above) run 7,650 tokens.
  - That is against a 9,000-token ceiling in `internal/assembly/boot/sift_webpentest_effect_test.go`, the same `boot.Build` effect-test pattern as `sift_operator_effect_test.go`.
  - The earlier character-count estimate in this section (2,000 to 2,700 tokens) undercounted badly, because it priced only the new tools & ignored the read-only triage tools web-pentest also carries; the measured number replaces it.
  - `builtin:operator` itself moved to 15,773 tokens (from 14,694) once `sqli_check` & `web_crawl` were added to it, still comfortably under its own 20,000-token ceiling.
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

### Future: Potential updates (Built for `v1.0.0`, items 4 to 12)

Committed for `v1.0.0` (see the release plan above); none has a design review yet, & each gets its design questions answered by the owner when its item starts.
- Each must keep the default tool schema budget at zero, & register only for an opt-in composition or an on-demand skill.
- Each must keep the single static binary. Adapters follow the Phase 5 rules (typed arguments, workspace-confined paths, sandbox, sentinel errors).
- Nothing here sends data off the machine: the project carries no telemetry.

- **Windows event-log forensics (done, see item 4):** `evtx_hunt` runs Hayabusa over `.evtx` files. A Chainsaw adapter is not built.
- **Offline network IDS (done, see item 5):** `suricata_pcap` & `zeek_pcap` run the engines over a pcap in the sandbox with no network & no operator scripts. They extend `pcap_inspect` & `tshark_inspect`.
- **Supply chain & IaC:** `osv_scan` & `checkov_scan` are built (Terraform plan JSON goes through `checkov_scan framework=terraform_plan`). Still open: `grype`/`syft` only if a gap shows against `osv_scan` & `trivy_scan`, & a reachability layer (which vulnerable function the code calls) that is off by design today.
- **Real-binary image (done):** `scripts/realbin/Containerfile` now pins `osv-scanner` 2.7.1, Hayabusa 4.5.2 & a public sample log by SHA-256, Checkov 3.4.15 in its own venv, & Suricata from apt.
  - Each hash was checked against the publisher's own (the osv-scanner checksum file, the GitHub release digest for Hayabusa); the sample log is pinned to a commit of its repository.
  - Hayabusa, Suricata, osv-scanner, Checkov & the OpenSSL TLS test all passed inside the built image under the real bwrap sandbox.
  - Not pinned: Zeek 9.0.2, because it is not in Debian. `TestRealBinZeek` skips in the image & was last run by hand against the `zeek/zeek` image.
- **Cloud posture, read-only (done, see item 7):** `prowler_scan` (AWS) & `iam_policy_check`. Not built: ScoutSuite, & Azure, GCP or Kubernetes through Prowler.
- **Live network diagnostics (done, see item 8; extended 2026-12-16):** `net_probe` covers TLS handshakes, DNS & DNSSEC records, TCP-connect timing, `delv` DNSSEC chain validation, fresh-approved AXFR attempts, and RPKI/BGP lookups against RIPE Stat with fresh acknowledgement.
  - `check=icmp|traceroute|mtr` run installed binaries under the OS sandbox on the host network only after `sift-code netprobe network on`; only resolved/approved addresses are passed. Offline certificate inspection is `cert_inspect`.
  - The in-process probes (`tls`, `dns`, `tcp_ping`, `rpki`, `bgp`) still run outside the OS sandbox; scope & the pinned resolved address are their network limits.
  - External binaries (`icmp`, `traceroute`, `mtr`, `dnssec`/`delv`, `axfr`/`dig`) run under the sandbox and fixed argv.
  - Loopback, link-local and cloud metadata targets work when explicitly scoped by the user or approved on the approval card; only unspecified and multicast addresses stay refused. The egress proxy admits those local destinations only for explicitly authorized active-scanner targets.
  - RPKI/BGP query RIPE Stat, so they require a fresh approval even for an in-scope prefix.
  - DNS was checked against systemd-resolved & public resolvers, and the extended checks against a Cloudflare quick-tunnel host & 1.1.1.0/24 on 2026-12-16.
- **Disk forensics (done, see item 9):** `disk_inspect` runs a fixed allow-list of Sleuth Kit commands, & `plaso_timeline` runs `log2timeline` then `psort`, both in one `[sift.disk]` container host that follows the Volatility pattern.
  - Images: the Sleuth Kit image is built by `sift-code disk pull` from an embedded recipe (Debian base by digest, Sleuth Kit 4.12.1 from a dated archive snapshot). plaso is `log2timeline/plaso` 20261027, pulled by digest.
  - Isolation, each verified inside a real container: no network device but loopback, evidence & root file system unwritable, the process running as the host user. Neither tool takes approval, as with `volatility_inspect`.
  - Checked with real ext4 & FAT images: partition table, file listing, a deleted FAT file read back with `icat`, a 0600 evidence file, & plaso timelines with and without a time window.
  - Limits: single-file images only (raw, or one-segment E01, VMDK or VHD); no multi-segment E01, LVM or encrypted volumes. plaso is slow on large images, defaults to `filestat`, & skips Volume Shadow Copies unless asked.
  - Not built: `tsk_recover` & `mactime` (the first writes files), `ifind`, `ffind` & `ils`, & a plaso hashing or analysis-plugin pass. `disk_inspect` cannot yet cross-check a file against the timeline.
  - The Sleuth Kit build needs `snapshot.debian.org` to be reachable, once. Rootless Docker still needs a world-readable image: it maps uids like rootless podman, & `--userns keep-id` does not exist there.
  - Budget: `builtin:operator` was 18,846 tokens after item 9 (the two tools cost about 975). The ceiling was raised from 20,000 to 25,000 on 2026-12-16, by decision, to leave about 6,150 tokens for the tools still to come.
  - Cost of that headroom if fully used: about 6,150 more cached tokens a turn, roughly $0.002 (flash) to $0.014 (v4-pro) per 100 turns. The real cost is context & tool-selection quality, so add a tool only when it needs the room.
- **Keyed engagement ledger (done, see item 10):** HMAC key in the state directory, a witness record of what the host last wrote, & `engagement key` commands. Windows has no sandbox deny-read, so the state directory is protected there by file permissions only.
- **Custom report templates & signing (done, see item 11):** brand colour, font, a PNG or JPEG logo, & chapter order are user-only settings applied over any built-in template. `engagement sign` writes a detached Ed25519 signature that the reader checks with `engagement verify-report`.
  - Not built: a signature embedded in the PDF or Word file (PAdES or CMS needs X.509 handling the standard library lacks), SVG logos, & a font choice in PDF output, which uses its embedded fonts.
  - The signing key sits beside the ledger key, so on Windows file permissions alone protect it.
  - `engagement key status` now reports whether the report signing key exists (2026-12-16).
- **Sigma correlation depth:** nested correlations, `value_median` & `value_percentile`, & `action: repeat` are not tested; the `near` reading (events on either side inside the timeframe) is this tool's, since Sigma no longer defines it.

---

### Future: DeepSeek V4.1 Flash 1214 quality plan (audited and first measured 2026-12-17)

DeepSeek's 1214 release note says the API is unchanged. Its one functional claim is parallel tool calls that cut end-to-end task time at comparable output length. The scores sit in chart images, read on 2026-12-27 (candidate 3 below).

The measured results below are small pilots (see the caveats); anything not listed under **Measured** is still a hypothesis.

- **1. Parallel tool calls (audited, nothing to change now).**
  - `internal/contract/config/policies.go` `ToolBatchPolicy` already tells the model to put independent calls in one reply, including edits to different files.
  - `partitionToolCalls` in `internal/runtime/agent/execute_batch.go` runs contiguous read-only calls together, up to 16 at once. A writer, a bash call that is not read-only, and a tool that needs its own place each run alone, in provider order.
  - The gap is writers: edits to disjoint files in one reply still run one after another. Local edits are fast against model latency, so the expected win is small. Do not build disjoint-path parallel writers until a trace shows time spent there. The barrier and checkpoint rules would have to stay intact.
- **2. Compaction threshold (hypothesis).**
  - Defaults: `compact_ratio = 0.90` of a 1,000,000-token window, `compact_mode = "fixed"`. `compact_mode = "auto"` folds early at 70%, which is still about 700,000 tokens.
  - Hypothesis: coding accuracy on long tasks drops well before that, and a lower fold point is a quality gain as well as a saving. A fold costs one cache miss, so measure cost beside accuracy.
  - Arms: control 0.90, `auto`, 0.50, 0.25. Tasks: `context-pressure`, `context-pressure-forced`, `compaction`, `longh-*`, and `benchmarks/realrepo`. The `benchmarks/compaction` CompactionBench measures what repeated folding loses.
- **3. Effort by phase (hypothesis).**
  - The flash entry defaults to `low`. Its ladder is disabled, low, high, max. The one effort comparison in DeepSeek's note puts 1214 at low against the previous version at max, so low may already be enough for edits.
  - Superseded on 2026-12-27: see **Adaptive effort** below.
  - The no-code experiment is `planner_model = "deepseek-flash"` with `role_efforts = { planner = "high" }`: `internal/assembly/boot/roles.go` builds a separate planner when the model matches but a planner effort is set.
  - Arms: control (low), `-effort high`, planner at high with `-force-planner`.
- **Measured (2026-12-17, `deepseek-flash` = 1214, peak hours, binary built from the prune branch).** Total spend CNY 5.13 (about US$0.7).
  - Candidate 3, effort: 8 tasks x 2 trials per arm. Control (low) and `-effort high` both solved 14/14. High cost USD 0.0316 against 0.0246 (+28%) and made 83 tool calls against 72. The suite is saturated at this difficulty, so there is no accuracy signal. Keep `low` as the default; do not adopt `high` globally.
  - Candidate 2, compaction: a 40,000-token simulated window (a full `[[providers]]` entry in config.toml with `context_window = 40000`; a partial entry fails with "kind is required"). On the `compaction` task, 6 trials per arm: ratio 0.90, 0.70 and 0.50 all solved 6/6.
  - Their total costs were USD 0.156, 0.127 and 0.143, with 20, 16 and 26 folds. One trial's cost ranged from USD 0.004 to 0.079 within a single arm, so the arms cannot be told apart. No change to the default is justified.
  - The 0.30 arm (a fold point of about 12,000 tokens) never finished and was killed. Its one surviving session shows 399 reads of the same chapter.
    - The fixed prefix (about 7,000 tokens) plus one chapter (about 5,000) already reaches the fold point, so every read folds and the model restarts.
    - Folds themselves are lossless: the model is shown an archive index, and it read it.
    - This is a degenerate setting, not a defect at a 1M window. A warning when the fold point is under roughly twice the prefix plus the largest tool output would stop a small-window provider hitting it.
- **Caveats on those results.**
  - Permission-mode auto already folds early at 70% whatever the ratio, so the 0.90 arm is not a pure 0.90.
  - The `compaction` task needs two chapters out of six and does not measure loss of needed context.
  - `e2ebench` caps total tokens (`-budget`) and then skips the remaining trials without failing, so check the skipped count; two early arms lost one trial that way.
  - The 8 to 59 step spread on identical `compaction` runs is explained below (trace, 2026-12-17).
  - The SWE-bench Verified subset (needs Docker) and planner-at-high were not run.
- **Adaptive effort (built 2026-12-27, opt-in, no gain measured).**
  - What it does: with `[agent] adaptive_effort = true` in the user file, a turn on official DeepSeek at its default low effort moves to `max` for the rest of the turn after 2 changes in a row fail their check, or after 10 rounds with no visible progress. It moves once. An effort the user picked is never changed.
  - It replaces the v1.2.0 rule that dropped to low after simple steps. That rule never ran on the default DeepSeek connection, which did not advertise per-request effort, and where it did run it switched prompt caches.
  - Each effort level has its own prompt cache (live probe, prompt of about 20,000 tokens): the first request at a new level misses the whole prompt, and going back to a level already used hits. So a run must not alternate levels.
  - DeepSeek's own 1214 charts, read by eye: DeepSWE v1.1 low 80.5, high 83.2, max 82.9; Terminal-Bench 4.1 low 47.6, high 51.3, max 61.1.
  - Measured on SWE-bench Verified, official grader. 25 tasks not rated under 15 minutes, usable in all three arms: low, adaptive and max each graded 23 solved, with 2, 1 and 1 wrong patches (the rest were grader errors). Cost USD 0.164, 0.152, 0.266.
  - 22 tasks rated 1 to 4 hours, with the failing tests visible: 22 of 22 in every arm. Cost USD 0.354, 0.375, 0.523. Max from the start cost 48% more than low and solved nothing extra.
  - The raise did not fire in any of those runs, so the adaptive arm there is a second low arm. On rule-guessing puzzles it did not fire either, including runs stuck for 60 rounds: the model explored with new commands, which counts as progress, instead of changing the file and failing.
  - The raise itself was checked end to end with the real binary against a scripted server: low for four requests, then max.
  - Not answered: whether raising helps a run that is really failing. That needs tasks Flash fails at low; these two sets are saturated.
- **Bash output and refusals (measured 2026-12-27 over 14 saved Flash sessions, nothing built).**
  - Bash is 79% of tool calls and about 91% of tool output. Generic clean-up (ANSI codes, repeated lines next to each other, trailing spaces) would save well under 1%.
  - Lowering the 32 KB output cap to 16 KB would remove 3.5% of bash bytes; 8 KB would remove 20.5% but cuts 739 of 4,505 results, and the cost of the re-reads that causes was not tested.
  - About 25% of the bytes are lines the session had already seen, nearly all from reading and searching files. Those are the model's own choices, and hiding them risks an edit against text it can no longer see.
  - 91 bash calls were refused or skipped in 2,770 rounds. The largest causes are deliberate safety rules, so they were left alone.
- **Trace of the step spread (2026-12-17, 4 trials at ratio 0.90 on the 40,000-token window, CNY under 1).**
  - Trials 1 and 2 never folded and took 9 steps. Trials 3 and 4 folded 9 and 5 times and took 45 and 28 steps.
  - The tool-call order shows why: `R1 R4 R2 R5 |fold| R1 R4 R2 R5 |fold| ...`. After every fold the model restarted the chapter trail from chapter 1.
  - A fold archives the dropped messages verbatim and points the model at the archive. The Host progress record (`compact_progress.go`) then carries the goal, task list, files changed and checks run. It carries nothing about files only read.
  - Built and measured below: the Host progress record now lists the files read before a fold.
- **Built 2026-12-17, small and advisory.**
  - `internal/runtime/agent/compact_thrash.go` warns once per session when 3 automatic folds land within 12 model requests, and names the fold point and the two settings to change. It was verified live against a 0.30 ratio on the 40,000-token window.
  - `cmd/e2ebench` now puts a warning at the top of the report when the token budget skipped runs, so a short arm is not read as a full sample.
- **Built 2026-12-17: files read go in the Host progress record (`compact_progress.go`).**
  - What it does: after a fold the record lists up to 20 files read earlier, oldest first, with the count left out. A re-read file moves to its latest place and is listed once. Reads of a fold archive (`.outputs/`) and failed reads are left out.
  - The label says the text is in the archive, not in view, and tells the model to carry on from the last file rather than start over.
  - It reverses an earlier decision. `TestFoldedProgressNamesChangedFilesAndPassedChecks` used to assert that a file only read must not appear.
    - That test now asserts it appears under the files read and never as a change.
    - Three new tests cover order, archive and failed reads, and the bound.
    - The reason for the old rule is not recorded anywhere I could find, so the owner should confirm the reversal.
- **Measured effect (the `compaction` task, 30,000-token simulated window, ratio 0.90, same peak-hour conditions, both binaries run side by side).**
  - Everything solved in both arms (before 12 of 12, after 18 of 18).
  - Among trials where a fold happened, before: 12 of 12 trials folded, 61 folds, and 61 of those 61 were followed by a restart of the trail at chapter 1. Tool calls per trial were 12, 51, 58, 18, 38, 36, 88, 90, 19, 18, 20 and 18.
  - After: 9 of 18 trials folded, 15 folds, 2 restarts. Tool calls per folded trial were 12 to 26.
  - Total cost for the batches: before USD 0.137 and 0.181 for 6 trials each, after USD 0.036 for 6 and 0.121 for 12.
- **Caveats on that result (for whoever picks this up).**
  - One synthetic task: a trail of 6 chapter files whose answer needs reading them in order. It is the kind of task the change targets and says nothing yet about edit-heavy or test-fix tasks.
  - Only 9 of 18 after trials folded at all. In the others the model chose a short tail read on its third request, before any fold, so the headline totals favour the new binary partly by model variance. The folded-trials comparison above is the fair one. Restarts are my count of a fold followed by a re-read of chapter 1.
  - Not measured: whether a longer record costs a normal post-fold request cache or tokens on a large session. The record rides the request tail and only appears after a fold, which already breaks the cache, but check it on a real 1M-window session.
  - Not run: the SWE-bench subset, and the repo's own `benchmarks/compaction` and `realrepo` suites. Run those before shipping this.
- **Open items for the next agent.**
  - Run `benchmarks/compaction` and `realrepo` with and without this change before opening a PR, and confirm the record stays within its token budget on a large session.
  - Decide whether the 20-file bound and the wording are right. A larger task may want the list grouped by directory.
  - Automated mode is now implemented (see below); its author's sentence is still cut off at "along with", so the runbook fields the owner meant to add remain open.
  - `golangci-lint` v2.12.2 crashes on this repo, so only `go vet`, `gofmt` and `repolint` were run.
  - The pilots used a binary built from the `chore/prune-hub-gui-routes` branch, not from `main`.
- **Protocol.**
  - Harness: `go run ./cmd/e2ebench -mode suite -bin <sift-code binary> -model deepseek-flash -trials 3 -checkpoints -json <arm>.json -out <arm>.md -task <ids>`, one `REASONIX_HOME` per arm so each arm's `config.toml` stays separate.
  - Report pass@1 and pass^3, tokens, cost, cache-hit rate, and `first_correct_ms`. Run a 5-task pilot first and read its cost before the full set.
  - Gate: accuracy no worse than control beyond noise. Three trials over a few dozen tasks detect only large effects, so treat a small difference as no result.
  - Order: 3 first (config only), then 2, then SWE-bench Verified subset (`-mode swebench`) for the arms that survive.
- **Not before measurement:** system-prompt or tool-schema edits, which risk the byte-stable cache prefix.

### Automated mode (implemented 2026-12-17; proposed 2026-12-17)

The owner's request: the user sends a prompt or a general target and goal, and the agent keeps working on its own, trying other paths and pipelines, until it reaches the goal or runs out of road. The points below are the owner's, plus the constraints that keep it inside the authorisation model above.

**Implementation status (2026-12-17).**

- `/automated [--steps N] [--tokens N] [--cost USD] [--minutes N | --seconds N] <goal>` starts an acknowledged run on every frontend through `control.Controller`; `/automated status` and `/automated stop` report and stop it.
- Defaults are mandatory when no flag is given: 40 steps, 200,000 tokens, USD 5, and 30 minutes; each cap can be lowered or raised within a safe range.
- The run reuses the Goal loop and its continuation/evidence rules, sets its own `progress_watch` pause and stop-on-stall, and cancels on any cap, on `/stop`, or on an out-of-scope target.
- The acknowledgement form goes through the controller's `Elicitor` with the run's limits and scope shown; an unobserved/headless session is refused, and YOLO, the model, or a sub-agent cannot answer it.
- Each run writes `automated` start/stop entries, one `step` entry per tool call (redacted args, bounded output plus SHA-256, scope decision, model/effort), and `attempt` entries, and inherits the run id and acknowledging name onto sift `tool`/`auth` entries.
- `engagement_log` reads a run with `run_id` and projects its structured working memory with `view="automated_state"`.
- `automated_record` is an automated-only contextual tool that writes validated `hypothesis`, `asset`, `fact`, `observation_negative`, `coverage`, `evidence`, `finding`, and `attempt` entries to the same ledger.
- Its host validation blocks duplicate/closed hypotheses, requires new evidence and reason to reopen, requires resolvable evidence hashes on findings, and requires all five discovery fields on coverage records.
- Deterministic guards derived from the same ledger flag/block constant-gate sweeps, stagnation without new evidence, over-broad negative observations, and environmental failures with one operator command.
- Target-facing sift tools declare target provenance; completion requires an intact ledger chain, findings backed by a verified artifact hash or recorded verified tool-output step, and refusal of target-origin-only proof.
- A step/token/cost/wall boundary requests one read-only write-back turn (with a `wrap-up` ledger summary) before stopping; out-of-scope stops stay hard stops.
- Automated runs use a read-only planner handoff (1-3 diverse hypotheses and todos, no target execution or completion) followed by worker turns, and an adversarial host review rejects version-only findings, missing evidence, open coverage, and closed-hypothesis retries.
- A contextual `taxonomy_lookup` offers stable WSTG/ATT&CK/CWE ids only during automated runs, existing playbooks (`finding-methodology`, plus `web-pentest`/`web-vuln-review` for web-shaped targets) are projected into the automated tail without changing the default listing.
- `retest` records accept `reproduced`, `fixed`, or `inconclusive` verdicts and require request, response, and negative-control citations.
- Each automated turn tail projects the embedded `automated-pentest` playbook (manual, hidden from normal listings) with route, adversarial-gate, evidence, negative-scope, discovery, and wrap-up rules; see `PLAN.md` for the ARTEX-informed roadmap.
- The open question below is resolved as: in-scope ordinary scans stay scope-authorised without a card, while fresh attack actions still show their required person card; any target outside configured scope stops the run without widening scope.

- **Acknowledgement gate.**
  - Starting the mode shows a strict host-owned prompt, collected like `engagement_request` through the controller's `Elicitor`. The model cannot supply or answer it.
  - The user must type their own name to acknowledge it. No approval mode, YOLO, or sub-agent can answer it, and a session with no approver is refused.
  - Every run is logged under that name. Acknowledge again each session.
- **Scope is a hard limit, not a hint.**
  - "Any path possible" means any path to the goal against targets the user has already authorised. The mode adds no authority: the engagement record, scope lists, window, and per-target approval all still apply.
  - A path that needs an out-of-scope target stops the run and tells the user. It never widens scope or edits the user's config.
  - **(resolved 2026-12-17)** In-scope ordinary active calls run under the existing scope authorisation without an extra card; fresh attack actions (for example `sqli_check` attack actions) still show their required person approval card. Out-of-scope targets stop the run even if a card would otherwise be offered.
- **The stall watch does not stop a run today.** `progress_watch` only reports a stall by default (`pause = false`, a user-only setting), and the loop above ran past its 20-round limit with nothing to end it. An Automated run must switch pause on for itself and set its own token and cost cap.
- **Mandatory limits.** A run sets a maximum of steps, tokens, cost, and wall-clock time. It also stops on the goal reached with evidence, on no progress after repeated attempts, and on the user's kill switch (`/stop`). The engagement's rate limits apply throughout.
- **Exploring paths.** The run keeps an attempt tree of hypothesis, attempt, and outcome, so dead ends are not repeated. It may switch between the tools and skills the active composition allows.
- **Logging and reproducibility.**
  - Extend the existing ledger. It already records decisions, tool calls, and saved files with hashes. Do not build a second log.
  - Each entry carries the run id, the acknowledging name, the time, the step, the tool and its arguments (redacted by the egress redactor), the result, the output (bounded, with the full output stored by hash), the scope decision it ran under, and the model and effort.
  - Entries chain by hash, so a gap or edit shows.
  - When asked, the model reads the run log through a read-only tool and writes a runbook: ordered commands, prerequisites, tool versions, scope, expected outputs, and which steps were dead ends. It gives instructions and does not replay anything by itself.
- **Owner's sentence was cut off:** the request ended at "along with". The owner should complete what the runbook or log must also include.
- **Tests required before it ships.**
  - The gate cannot be answered by the model, YOLO, or a sub-agent.
  - An out-of-scope target stops a running run.
  - A budget limit stops the run.
  - The log is complete, and a tampered entry is detected.

## Post-v1.0.0 additions

- `binary_triage` now reports whole-file entropy, known packer signatures, x86/x86-64 RET-terminated ROP candidate windows with file offsets, and WebAssembly magic.
- `jwt_inspect` (`sec-triage`, `web-pentest`, `operator`) decodes JWTs offline, flags alg=none, key headers, suspicious kid, and expiry anomalies, and verifies an HS256/384/512 HMAC when a secret is supplied.
- `/finding-methodology` embeds evidence-discipline guidance adapted from Decepticon (counterevidence, confidence calibration, severity anchors, attack chaining, fix verification).
- `/web-vuln-review` & `/llm-redteam` add manual, read-only source-review & AI/LLM red-team playbooks adapted from Decepticon's analyst & LLM red-team taxonomies, routed through existing tools; `/ctf` hands web challenges to `/web-vuln-review`.
- `secret_scan` names AI provider tokens (OpenAI project, Anthropic, Hugging Face, Groq, xAI, Perplexity, Replicate) before the generic API-key rule.
- `/ad-review`, `/cloud-posture-review`, & `/firmware-iot-review` add manual read-only playbooks adapted from Decepticon's AD, cloud, & IoT lanes, using existing tools & naming coverage limits (`prowler_scan` is AWS-only; no exploit payloads or live device actions).
- The active web tools share one HTTP request-file parser & output redactor, & the managed containers share one name/label/resource-constraint helper set.
- Auto compaction (`[agent] compact_mode = "auto"`, or `compact-ratio auto`) estimates a long session from host-side token growth/context without a model prompt.
  - At 70% of the window it folds early when the turn has tool work, multiple user turns, a prior fold, or growth crossing the base threshold.
  - It stays opt-in; permission-mode auto enables it for the executor, while YOLO and other modes require the setting. The CLI guidance recommends 50% for further savings when earlier context loss is acceptable.
- `interactive_session` runs allowlisted interactive consoles (msfconsole, gdb, radare2, nc, ssh, sqlmap, python, shells) in a native PTY under the bash sandbox & session job manager, with `/interactive-session` guidance; no tmux dependency.
- `ghidra_inspect` runs headless Ghidra (`analyzeHeadless`) offline under the OS sandbox in a fresh temporary project for overview/functions/decompile/xrefs, with `/ghidra` guidance; doctor reports Ghidra detection.
- `/stats` prints a host-local timing breakdown for the session. The default dark theme is `ssepiol`, and headless sessions resolve automatic display currency from the provider wallet before the first turn.
- Cloud and Nornir tool schemas build through `encoding/json`, and the remaining `reasonix` CLI strings now read `sift-code`.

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

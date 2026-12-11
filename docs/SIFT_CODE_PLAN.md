# `sift-code` Architecture & Development Plan

> **For contributors and AI coding agents:** This document is the source of truth for `sift-code`'s architecture, non-negotiable invariants, completed phases, and remaining work. Always use a **feature branch → Pull Request → merge into `main`** workflow.

## Vision & Core Invariants

`sift-code` is a terminal-first Go 2.x coding, cybersecurity, and network engineering agent forked from [`esengine/DeepSeek-Reasonix`](https://github.com/esengine/DeepSeek-Reasonix) (`studio` branch, final upstream release `v2.61.0`, MIT License preserved).

Every change must uphold four non-negotiable invariants:

1. **DeepSeek Prefix-Cache Efficiency (0-Token Default Regression):**
   - Never inflate the unconditional built-in tool schema budget (`internal/tools/builtin/schema_budget.json`, 7,185 tokens) for default coding sessions.
   - Scope cybersecurity & network engineering tools strictly to opt-in agent compositions (`builtin:sec-triage`, `builtin:net-diag`), on-demand embedded skills (`invocation: manual` in `internal/ext/skill/builtincontent/`), or `use_capability` / MCP.
   - Verify with `go test ./internal/assembly/boot -run TestCompositionUnselectedAndStandardPreserveWireBytesAndLegacyStorage` and `go test ./internal/tools/builtin -run Budget`.
2. **Single Static Binary (`CGO_ENABLED=0`):**
   - Core native Go tools compile into `bin/sift-code` with zero CGo or external runtime dependencies (`make build`).
   - External CLIs (e.g. `wyn-cmd` tools, `tshark`, `semgrep`, `trivy`) integrate via allowlisted adapters (`sift_tool`) or MCP servers when present on `PATH`.
3. **Drop-In Compatibility:**
   - Preserve `~/.reasonix`, `REASONIX.md` / `AGENTS.md` / `CLAUDE.md`, `REASONIX_*` env vars, and **VS Code / editor ACP v1** (`sift-code acp` + `_reasonix.io` metadata).
   - Every new `config.toml` key must be declared with its security class in `internal/contract/settings/declare.go`.
4. **Safe-by-Default Artifact Handling:**
   - Security and network triage compositions (`builtin:sec-triage`, `builtin:net-diag`) exclude all file-mutation tools and enable automatic deterministic secret/PII redaction before LLM egress.

---

## Architecture Map

| Layer | Path | Responsibility |
| --- | --- | --- |
| Built-in Compositions | `internal/contract/agentcomposition/builtins.json` | Defines `builtin:general`, `builtin:minimal`, `builtin:sec-triage`, `builtin:net-diag` (+ `builtin-revisions.json`) |
| LLM-Egress Redaction | `internal/base/secrets/egress_redactor.go` | Session-scoped deterministic secret/PII redactor (`[REDACTED:KIND:N]`) |
| Runtime Choke Point | `internal/runtime/agent/run_loop.go` | Applies `EgressRedactor` to tool `Content` and `RawContent` before model history |
| Boot Wiring | `internal/assembly/boot/build.go` | Activates `sift.Register()` and auto-redaction for hardened compositions |
| Native Domain Tools | `internal/tools/sift/` | `secret_scan`, `log_triage`, `config_audit`, `sift_tool`, `net_calc`, `net_config_lint`, `pcap_inspect` |
| Remote NetDiag Safety | `internal/safety/shellsafe/netdiag.go` | Bypass-resistant read-only Linux & enterprise `show` SSH command allowlist |
| Embedded Skills | `internal/ext/skill/builtincontent/` | Manual-invocation read-only playbooks (`/sec-audit`, `/incident-triage`, `/net-review`, `/pcap-hunt`, `/linux-net-diag`) |
| CLI & TUI Controls | `internal/frontend/cli/`, `internal/session/control/slash_settings.go` | `--agent-composition`, `--redact`, and live `/redact [on\|off]` |

---

## Status & Phased Roadmap

### Phase 1: Presets & Hardened Egress Redaction — **Done** (`8ac5cbe58`)
- [x] Added `builtin:sec-triage` and `builtin:net-diag` compositions (read-only toolsets, excluding all file-mutation tools).
- [x] Implemented session-scoped deterministic `EgressRedactor` (`internal/base/secrets/egress_redactor.go`) wired into `internal/runtime/agent/run_loop.go`.
- [x] Added `Guarded` user-global `[secrets]` config keys (`egress_redaction = "auto" | "always" | "off"`, `redact_private_ips`, `redact_emails`).
- [x] Added `--redact` CLI flag and live `/redact [on|off]` TUI slash command with session redaction count.

### Phase 2: Hybrid Triage Tools, Skills & Registry Cleanup — **Done** (`5181a5ae4`)
- [x] Removed retired upstream hosted registry (`internal/ext/market/` and `serve/market*.go`).
- [x] Built native Go triage tools (`secret_scan`, `log_triage`, `config_audit`) and allowlisted `wyn-cmd` CLI bridge (`sift_tool`) in `internal/tools/sift/`.
- [x] Scoped registration strictly to `builtin:sec-triage` and `builtin:net-diag` in `internal/assembly/boot/build.go`.
- [x] Added embedded read-only skills `/sec-audit` and `/incident-triage` (`invocation: manual`).

### Phase 3: Network Engineering Helpers & Read-Only SSH Safety — **Done** ([PR #3](https://github.com/wyn-cmd/sift-code/pull/3))
- [x] Implemented `net_calc` (IPv4/IPv6 CIDR/subnet info, containment, overlap, splitting, well-known port lookup).
- [x] Implemented `net_config_lint` across Linux (`nftables`/`iptables`/WireGuard), Enterprise (Cisco IOS/NX-OS, Junos, Arista), Cloud/K8s (`NetworkPolicy`, VPC SG), and Proxy (`nginx`/HAProxy).
- [x] Implemented zero-dependency pure-Go `pcap_inspect` for classic `.pcap` and `.pcapng` captures (flows, protocols, TCP SYN/RST, DNS queries).
- [x] Added `shellsafe.IsReadOnlyRemoteNetDiag` allowlist with chaining/injection rejection tests.
- [x] Added embedded read-only skills `/net-review`, `/pcap-hunt`, and `/linux-net-diag`.

### Phase 4: TUI Polish, Branding, `v0.1.0` Release & Post-Release Self-Update — **In Progress**
- [x] **CLI Branding:** Updated `--version` output (`sift-code <version>`) and `version --verbose` / `--json` (`upstream_base: DeepSeek-Reasonix v2.61.0`).
- [x] **`sift-code doctor sift` Extensions:** Reports active `[secrets]` egress redaction policy, detected `wyn-cmd` security/network CLIs (`sift.DetectInstalledTools()`), system net/sec CLIs (`tshark`, `tcpdump`, `mtr`, `dig`, `ss`, `nft`, `iptables`, `wg`, `semgrep`, `trivy`, `yara`, `osqueryi`, `nuclei`, `nmap`), and SSH config presence (`--json` supported).
- [ ] **First Working Release (`v0.1.0`):** Run full `make vet`, `make build`, `make test`, `make acp-conformance`, and publish cross-compiled static archives (`sift-code-<os>-<arch>` + `SHA256SUMS`) to `wyn-cmd/sift-code` GitHub Releases via `.goreleaser.yaml`.
- [ ] **Post-First-Release Installer & Self-Upgrade:**
  - Polish direct GitHub/local skill & plugin installer (`internal/ext/installsource/`) for `sift-code`.
  - Remove unused upstream Studio desktop updater (`internal/platform/update/` pointing at `dl.reasonix.io`) and `crash.reasonix.io` gateway fallback.
  - Re-point `internal/frontend/cli/upgrade.go` (`sift-code upgrade` / `--check`) at `https://api.github.com/repos/wyn-cmd/sift-code/releases` verifying `sift-code-<os>-<arch>` + `SHA256SUMS`.

### Phase 5+: Cybersec & NetEng Ecosystem Expansion — **Planned**
Optional integrations via `sift_tool` allowlist extensions, skills, or MCP presets (never bloating default schemas):
- **Cybersecurity:**
  - **Semgrep (`semgrep` / `semgrep-mcp`)** — semantic SAST scanning & custom rule authoring.
  - **Trivy (`trivy`)** — filesystem, container, IaC, dependency CVE, and SBOM scanning.
  - **YARA / YARA-X (`yara`)** — binary/malware/artifact signature matching during incident triage.
  - **osquery (`osqueryi`)** — read-only SQL queries over live host telemetry (processes, sockets, users, packages).
  - **Nuclei (`nuclei`)** — opt-in, approval-gated template vulnerability scanning.
- **Network Engineering:**
  - **Batfish** — pre-change mathematical modeling of BGP/OSPF/ACL/firewall configs before touching live hardware.
  - **NetBox MCP** — read-only Source of Truth queries for IPAM, device roles, racks, and topologies.
  - **SuzieQ MCP** — multi-vendor historical & live operational state observability (BGP, MAC, routing, interface drops).
  - **Nornir** — multi-vendor Python automation workflows paired with read-only validation gates.
  - **tshark** — deep packet payload/TLS/HTTP dissection complementing pure-Go `pcap_inspect`.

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
```

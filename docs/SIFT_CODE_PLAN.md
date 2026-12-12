---
owner: "@SivanCola"
backup: "@esengine"
status: active
reviewed: 2026-12-12
---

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
| External Scanner Adapters | `internal/tools/sift/scanner_exec.go` + `*_scan.go`, `tshark_inspect.go` | `semgrep_scan`, `trivy_scan`, `yara_scan`, `tshark_inspect`: typed arguments, no shell, workspace-confined paths, launched under the bash OS sandbox spec |
| Remote NetDiag Safety | `internal/safety/shellsafe/netdiag.go` | Bypass-resistant read-only Linux & enterprise `show` SSH command allowlist |
| Embedded Skills | `internal/ext/skill/builtincontent/` | Manual-invocation read-only playbooks (`/sec-audit`, `/incident-triage`, `/net-review`, `/pcap-hunt`, `/linux-net-diag`) |
| CLI & TUI Controls | `internal/frontend/cli/`, `internal/session/control/slash_settings.go` | `--agent-composition`, `--redact`, and live `/redact [on\|off]` |

---

## Status & Phased Roadmap

### Phase 1: Presets & Hardened Egress Redaction (Done, `8ac5cbe58`)
- [x] Added `builtin:sec-triage` and `builtin:net-diag` compositions (read-only toolsets, excluding all file-mutation tools).
- [x] Implemented session-scoped deterministic `EgressRedactor` (`internal/base/secrets/egress_redactor.go`) wired into `internal/runtime/agent/run_loop.go`.
- [x] Added `Guarded` user-global `[secrets]` config keys (`egress_redaction = "auto" | "always" | "off"`, `redact_private_ips`, `redact_emails`).
- [x] Added `--redact` CLI flag and live `/redact [on|off]` TUI slash command with session redaction count.

### Phase 2: Hybrid Triage Tools, Skills & Registry Cleanup (Done, `5181a5ae4`)
- [x] Removed retired upstream hosted registry (`internal/ext/market/` and `serve/market*.go`).
- [x] Built native Go triage tools (`secret_scan`, `log_triage`, `config_audit`) and allowlisted `wyn-cmd` CLI bridge (`sift_tool`) in `internal/tools/sift/`.
- [x] Scoped registration strictly to `builtin:sec-triage` and `builtin:net-diag` in `internal/assembly/boot/build.go`.
- [x] Added embedded read-only skills `/sec-audit` and `/incident-triage` (`invocation: manual`).

### Phase 3: Network Engineering Helpers & Read-Only SSH Safety (Done, [PR #3](https://github.com/wyn-cmd/sift-code/pull/3))
- [x] Implemented `net_calc` (IPv4/IPv6 CIDR/subnet info, containment, overlap, splitting, well-known port lookup).
- [x] Implemented `net_config_lint` across Linux (`nftables`/`iptables`/WireGuard), Enterprise (Cisco IOS/NX-OS, Junos, Arista), Cloud/K8s (`NetworkPolicy`, VPC SG), and Proxy (`nginx`/HAProxy).
- [x] Implemented zero-dependency pure-Go `pcap_inspect` for classic `.pcap` and `.pcapng` captures (flows, protocols, TCP SYN/RST, DNS queries).
- [x] Added `shellsafe.IsReadOnlyRemoteNetDiag` allowlist with chaining/injection rejection tests.
- [x] Added embedded read-only skills `/net-review`, `/pcap-hunt`, and `/linux-net-diag`.

### Phase 4: TUI Polish, Branding, `v0.1.0` Release & Post-Release Self-Update (Done)
- [x] **CLI Branding:** Updated `--version` output (`sift-code <version>`) and `version --verbose` / `--json` (`upstream_base: DeepSeek-Reasonix v2.61.0`).
- [x] **`sift-code doctor sift` Extensions:** Reports `[secrets]` egress redaction policy, detected `wyn-cmd` CLIs (`sift.DetectInstalledTools()`), system net/sec CLIs (`tshark`, `tcpdump`, `mtr`, `dig`, `ss`, `nft`, `iptables`, `wg`, `semgrep`, `trivy`, `yara`, `osqueryi`, `nuclei`, `nmap`), and SSH config (`--json`).
- [x] **First Working Release (`v0.1.0`):** Published cross-compiled static archives (`darwin`, `linux`, and unsigned `windows` CLI `.zip` builds for `amd64`/`arm64` + `SHA256SUMS`) to `wyn-cmd/sift-code` GitHub Releases.
- [x] **CLI Self-Upgrade:** Re-pointed `internal/frontend/cli/upgrade.go` (`sift-code upgrade` / `--check`) directly at `https://api.github.com/repos/wyn-cmd/sift-code/releases` with `sift-code-<os>-<arch>` + `SHA256SUMS` verification and removed the retired `crash.reasonix.io` gateway fallback.
- [ ] **Post-Release Follow-ups (Optional):** Polish direct GitHub/local installer (`internal/ext/installsource/`) and prune unused Studio-only `internal/platform/update/` package.

### Phase 5: Cybersec & NetEng Ecosystem Expansion (In progress)
Optional integrations, never bloating default schemas. The ten candidates ship in four groups ordered by risk.
Each group is one release, and a group does not start until the one before it is merged.

Every external CLI adapter has:
- typed arguments, never free-form argv, and workspace-confined paths;
- failure causes carried as sentinels: `ErrScannerMissing`, `ErrScannerTimeout`, `ErrScannerUnconfined`, `ErrPathOutsideWorkspace`, `ErrScannerOutput`;
- the bash OS sandbox spec around the launched process.

#### Group 1 -> `v0.2.0`: Local artifact scanners (Done)
Read-only scanners over files already in the workspace. Registered only for hardened compositions; `sec-triage` gets all four, `net-diag` gets `trivy_scan` (IaC) and `tshark_inspect`.
- [x] **Semgrep** → `semgrep_scan`: `--metrics=off`, `--disable-version-check`; rules from a workspace path or a `p/<pack>` only (`auto`, URLs, `r/`, `s/` refused with `ErrRuleSource`).
- [x] **Trivy** → `trivy_scan`: modes `vuln`, `misconfig`, `secret`, `license`, `sbom` (CycloneDX). Offline and telemetry-off by default through `TRIVY_*` env, so older releases ignore options they lack; `update_db: true` opts into downloads. Secret `Match` text and passing checks never reach the model.
- [x] **YARA** → `yara_scan`: `yara -w -N [-r] [-s]` (YARA ≥ 4.0); reports rule → file and string ids/offsets, never matched bytes.
- [x] **tshark** → `tshark_inspect`: `-n -r` only (no live capture, no name resolution, no `-w`); fixed modes `protocols`, `conversations`, `endpoints`, `http`, `dns`, `tls_sni`, plus `packets`/`fields` with a validated display filter and field names.
- [x] Skills `/sec-audit`, `/incident-triage`, `/pcap-hunt` point at the new tools.
- Verified against real binaries: Semgrep 1.189.0 and Trivy 0.77.0. **Not yet run against real binaries:** YARA and tshark (covered by fake-binary argv and parser tests only).
- Known gaps carried forward: YARA-X (`yr`) is not supported; tshark still loads the user's own Wireshark Lua plugins; `sift_tool` itself still runs unsandboxed.

#### Group 2 -> `v0.3.0`: Live read-only state
- [ ] **osquery (`osqueryi`)**: adapter that accepts a single `SELECT` statement, enforced by parsing, not by matching words; no `ATTACH`, no writes, row and time caps.
- [ ] **NetBox MCP**: declared read-only MCP preset for IPAM, device roles, racks and topology, attached to `net-diag` through its `mcp` members.
- [ ] **SuzieQ MCP**: read-only MCP preset for multi-vendor operational state (BGP, MAC, routes, interface drops).

#### Group 3 -> `v0.4.0`: Pre-change modelling
- [ ] **Batfish**: first integration that depends on a running service (Batfish container + `pybatfish`). Needs a decision on where the service runs and how the host reports it unavailable before any code lands.

#### Group 4 -> `v0.5.0`: Active, approval-gated tools
- [ ] **Nuclei**: sends traffic to live targets, so it breaks the read-only promise of `sec-triage`. Needs a design for an explicit target scope (allow-listed hosts) and per-run approval before implementation.
- [ ] **Nornir**: multi-vendor automation that can change devices; only read-only validation tasks behind the same approval gate, or a separate non-hardened composition.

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

---
owner: "@wyn-cmd"
status: active
reviewed: 2026-12-14
---

# Shipping a `sift-code` release

How a prepared `sift-code` branch becomes a tagged GitHub release. The worked values below are for `v0.8.0`.

## Owners

| Role | Who |
| --- | --- |
| Maintainer & release approver | [wyn-cmd](https://github.com/wyn-cmd), the only maintainer since the fork |
| Shipper | Whoever the maintainer asks to run these steps |

## Preconditions

1. The release branch MUST hold every change for the version; for `v0.8.0` that is `feat/v0.8.0-hardening`, branched from `main` after `v0.7.0`.
2. The previous release MUST be tagged on `main` (`v0.7.0` is).
3. The shipper MUST have `git` push access & the GitHub CLI (`gh`), authenticated as the maintainer or with their approval.
4. The machine SHOULD have Go at the `go.mod` toolchain (`go1.26.11`), `zip`, & `sha256sum` or `shasum`.
5. `make realbin` SHOULD have passed on the release commit or the changes since its last pass MUST NOT touch an external adapter. It needs podman (or Docker), uv, & network access.

## Steps

1. Run the local gates from `REASONIX.md` on the release branch:

```sh
gofmt -l .
go vet ./...
GOTOOLCHAIN=go1.26.11 make lint
make check
go test ./internal/tools/sift/... ./internal/frontend/... ./internal/base/... ./internal/ext/... ./internal/tools/builtin/ ./internal/assembly/boot/
```

2. Commit the branch, push it, & open a pull request into `main` whose body follows *v0.8.0 pull request body* below.
3. Wait for CI to pass & for the maintainer to approve. Only the maintainer merges.
4. On the merged `main`, tag & push the release:

```sh
git checkout main && git pull --ff-only
git tag -a v0.8.0 -m "sift-code v0.8.0"
git push origin v0.8.0
```

5. Build the release assets from the tagged commit. The binaries take their version from `git describe`, so the tag MUST exist first:

```sh
make clean
make release-assets   # -> dist/sift-code-<os>-<arch>.tar.gz, dist/sift-code-windows-<arch>.zip, dist/SHA256SUMS
```

6. Publish the release with exactly those seven assets & the notes below:

```sh
gh release create v0.8.0 --title "sift-code v0.8.0" --notes-file <file holding the v0.8.0 notes> \
  dist/sift-code-*.tar.gz dist/sift-code-windows-*.zip dist/SHA256SUMS
```

### v0.8.0 release notes

**Hardening**

- `sift_tool` now runs its allow-listed companion CLIs inside the OS sandbox, like every other adapter.
- `tshark_inspect` never loads your personal Wireshark Lua plugins or profiles.
- `semgrep_scan` & `trivy_scan` (with `update_db`) work under the sandbox's read-only home folder.
- `volatility_inspect` works on SELinux hosts (Fedora, RHEL), so the container no longer needs the evidence relabelled.
- `suzieq_query` renders `summarize` results instead of failing to parse them.
- `sift-code nornir setup` works where uv only downloads Python on request, such as Fedora's packaged uv.

**New**

- `yara_scan` supports YARA-X (`yr`) through `engine` (`auto`, `yara`, or `yara-x`), & `doctor sift` reports `yr`.
- The TUI's `/mcp` panel has a preset picker where pressing `p` installs the read-only NetBox preset.
- `sift-code volatility pull` builds a pinned local Volatility 3 2.28.2 image from a recipe in the binary, with the base image & wheels pinned by hash.
- `make realbin` runs every adapter against its real tool, & `make release-assets` packages a release.

**Upgrade notes**

- If you never set `[sift.volatility] image`, run `sift-code volatility pull` once since the old default image was never published.
- The Volatility container now runs with SELinux label separation disabled, while network, filesystem, & privilege limits are unchanged.

### v0.8.0 pull request body

| Section | Content |
| --- | --- |
| Cause | Closes the gaps Phase 5 carried forward (unsandboxed `sift_tool`, tshark Lua plugins, no YARA-X, CLI-only presets) & runs every adapter against its real tool, which found seven defects fake binaries could not. |
| Blast radius | Sift adapters in `internal/tools/sift/`, the `/mcp` TUI panel & `GET /mcp/presets`, `nornir setup`, `volatility pull`, `doctor sift`, the Makefile, & docs. Default coding sessions & the schema budget are unchanged. |
| Neighbouring behaviours tested | Every adapter's unit tests, the `/mcp` panel's add, review, install, & Esc paths, preset install ignoring caller launch fields, credential sink registry, composition wire-byte & budget tests, & `make realbin` (14 real-tool tests). |
| Why this layer | Sandboxing & cache grants sit in `scannerHost`, which every adapter shares, & presets are served by `serve` & installed through the existing controller port, so every frontend uses one path. |

## v1.0.0 release notes

`v1.0.0` ships every item in the `v1.0.0` release plan after `v0.9.1`.

**New tools & workflows**

- `sqli_check` (sqlmap, in `sec-active` & `operator`) with shared `request_file` redaction, `web_crawl` (ZAP container or pure-Go crawler), & the `builtin:web-pentest` composition.
- `evtx_hunt` (Hayabusa), `suricata_pcap` & `zeek_pcap` over offline captures.
- `osv_scan` & `checkov_scan` for supply-chain & IaC findings, plus `iam_policy_check` & `prowler_scan` (AWS) for read-only cloud posture.
- `net_probe` for TLS, DNS & DNSSEC, TCP-connect timing, ICMP, traceroute, mtr, AXFR, RPKI & BGP.
- `disk_inspect` (Sleuth Kit) & `plaso_timeline` in networkless containers, with `sift-code disk pull` to build or pull them.
- `jwt_inspect`, `interactive_session`, `ghidra_inspect`, & AI-provider token rules in `secret_scan`.
- Custom report templates & brand settings, detached Ed25519 report signing, & a keyed HMAC engagement ledger.
- Per-user plugin packages with Reasonix manifest compatibility & sandboxed package runtimes.
- Sigma correlation & `near` rules, plus auto compaction (`compact_mode = "auto"` / `compact-ratio auto`).

**Upgrade notes & migration**

- Active scans now require an engagement record with `reference` & `authorised_by`, or `--self-owned`. Set it with `sift-code engagement set ...`, `sift-code --self-owned`, or the `engagement_request` form. An install that ran Nuclei or nmap with an empty record is refused after upgrading.
- `nmap_scan` service/version detection & `scripts` need the user opt-in `sift-code nmap network on`. Plain port scans stay confined on Linux. `net_probe` `icmp`/`traceroute`/`mtr` need `sift-code netprobe network on`.
- The engagement ledger is keyed. Its HMAC key lives in `<Reasonix home>/engagement/ledger.key` (0600). Export or back it up with `sift-code engagement key export`. Ledger entries now carry an `agent` field, so an older binary reads a labelled ledger as broken. Upgrade every client that reads the ledger.
- Report signatures carry their own public key. `verify-report` trusts only a key you pass or this machine's own signing key (`sift-code engagement key public`).
- Compaction still defaults to `0.90` for legacy compatibility. `0.50` & `0.70` are recommended for new sessions. The archive index, prior-archive links, & Host progress record keep earlier folds cheap to resume from.
- Plugin packages install per user in the state directory, & no online marketplace ships. Existing Reasonix packages install unchanged.
- New container-backed tools are Linux-only where a shared kernel is required (`prowler_scan`, disk forensics, ZAP container). Check `sift-code doctor sift`.

### v1.0.0 pull request body

| Section | Content |
| --- | --- |
| Cause | Completes the `v1.0.0` release plan, including active testing, forensics, supply-chain, cloud, network diagnostics, keyed ledger, report signing, plugin packages, & final bug review (finding #39 fixed). |
| Blast radius | Sift tools & compositions, skill registry (`builtin_embed.go`), engagement config/ledger, report writers, plugin package loading, compaction defaults/guidance, docs & guide pages. Default coding sessions keep their schema budget. |
| Neighbouring behaviours tested | Sift adapter & composition tests, boot effect tests (including the full `internal/assembly/boot` suite), skill listing/gating tests, engagement ledger/key tests, report signing tests, guide search-index validation, `make check`, `go vet ./...`. |
| Why this layer | Tool adapters live in `internal/tools/sift`, shared scope/ledger/report behaviour is in the controller & boot assembly, & embedded skill metadata is parsed once in `skillFromEmbedded`, so every frontend & composition inherits one path. |

## v1.0.1 release notes

`v1.0.1` is a polish release on top of `v1.0.0`.

**Changes**

- Added `/stats`, a local timing breakdown for turns, model wait, model reply, tool run, other time, requests, and retries. It stays on the host and never enters a prompt.
- Added the `ssepiol` dark theme style and made it the default `ui.theme_style`. Named palette styles can now set a full palette instead of only an accent.
- Headless sessions now read the provider wallet before the first turn so automatic display currency resolves without an interactive frontend.
- Replaced the remaining `reasonix` CLI strings with `sift-code`, including doctor, plugin, MCP, subagent, task, notification, and setup output.
- Cloud and Nornir tool schemas now build through `encoding/json` instead of string concatenation.
- Removed the root `AGENTS.md` and `CLAUDE.md` stubs. The binary still reads project memory files named `AGENTS.md` or `CLAUDE.md` when present in a workspace.
- Cleaned punctuation in project Python tool docstrings and added regression tests for the new timing, theme, currency, and schema behavior.

### v1.0.1 pull request body

| Section | Content |
| --- | --- |
| Cause | Finishes the rebrand text cleanup and adds local timing statistics, a new default theme, wallet currency adoption before the first turn, and safer tool schema generation. |
| Blast radius | CLI and TUI copy, terminal themes, `/stats` handling, controller timing stats, display currency startup, and the Prowler, Checkov, and Nornir tool schemas. Default coding sessions keep their schema budget. |
| Neighbouring behaviours tested | Config defaults, theme selection, TUI slash commands, serve stats route, controller timing and currency tests, cloud tool schema tests, i18n catalog tests, and the standard PR checklist. |
| Why this layer | Timing lives in the controller sink, currency adoption sits in the turn orchestrator, and schema changes stay inside each adapter so every frontend inherits the same behavior. |

## v1.0.2 release notes

`v1.0.2` is a polish and hardening release on top of `v1.0.1`.

**Changes**

- Redesigned the prompt as a rounded box that resizes with the terminal. The top edge shows the model, the repository, branch and diff counts, and the clock. The bottom edge shows cache, context, compaction, balance, and cost telemetry.
- Reduced the status footer to a single line with the mode and state on the left and the effort setting on the right.
- `/exit` now works exactly like `/quit` and appears in the slash menu whenever the host declares a quit command.
- `web_crawl` now quotes the authentication header it hands to ZAP, so spaces, quotes, and shell characters in a token can no longer split or expand the argument.
- `crypto_decode` rejects out of range read limits before opening a file.
- Documented why each subprocess launch is safe for CodeQL, including the bash tool, grep, video reading, scanners, interactive sessions, and plugin sidecars.
- Updated the install examples in both READMEs to `v1.0.2`.

### v1.0.2 pull request body

| Section | Content |
| --- | --- |
| Cause | The prompt wasted rows and hid the model and clock, `/exit` was not offered as a quit command, and code scanning flagged unquoted ZAP arguments and unbounded reads. |
| Blast radius | TUI composer and footer layout, slash completion, the `web_crawl` ZAP arguments, the `crypto_decode` file reader, and README install examples. |
| Neighbouring behaviours tested | TUI layout at narrow widths, mouse and scrollbar handling, slash menu and quit aliases, ZAP quoting, and the full `internal/frontend/tui` suite. |
| Why this layer | The box is drawn in the composer view so every mode shares one layout. Quoting lives in a single helper used by both ZAP paths. |

## v1.0.3 release notes

`v1.0.3` adds an opt-in startup update prompt and theme-aware mode badges on top of `v1.0.2`.

**Changes**

- Added `[cli] auto_update`, off by default and settable only in the user config. When on, startup checks the latest stable release in the background with a 1.5 second limit, and asks whether to install it before input opens.
- Installing from the prompt uses the same checksum verification as `sift-code upgrade`. Declining is remembered, so the same release is not offered again.
- The check never runs for dev builds, package-managed installs, or non-interactive sessions, and it fails silently when GitHub is unreachable.
- The Auto, Plan, and YOLO mode badges now follow the active theme. Under `ssepiol`, Auto matches the repository name color, Plan matches the model name color, and YOLO uses the theme's danger color.
- Added `docs/STYLE.md` covering prose, release notes, Python docstrings, and commit rules.
- Updated `SECURITY.md` for the `1.x` series.

**Upgrade notes**

- Nothing changes unless you set `auto_update = true` under `[cli]` in your user `config.toml`.

### v1.0.3 pull request body

| Section | Content |
| --- | --- |
| Cause | Users had to run `sift-code upgrade` by hand to learn about releases, and the mode badges ignored the theme. |
| Blast radius | CLI startup in `runTUI`, the `[cli]` config section and settings registry, the TUI mode badge, and docs. The default path makes no network call. |
| Neighbouring behaviours tested | Off by default, project files cannot enable it, ETag reuse, 1.5 second budget, decline memory, install success and failure, managed installs, theme badge colors, and the config and settings suites. |
| Why this layer | The check reuses the verified install path in `upgrade.go`, and the badge colors come from the shared palette so every theme inherits them. |

## v1.0.4 release notes

`v1.0.4` preserves multi-line cursor positions in TUI history recall, removes unused legacy packages, and adds the DeepSeek V4.1 Flash 1214 efficiency benchmark.

**Changes**

- Preserved the composer caret position when stepping through multi-line prompt history in the TUI, and checked visual wrap boundaries so wrapped single-line prompts keep up and down arrow navigation.
- Removed unused `internal/state/mutation`, `internal/runtime/completion`, `internal/platform/packagegrant`, remote host config, and theme install code, along with unused i18n strings and mutation security docs.
- Updated `.github/workflows/ci.yml` to drop the removed `internal/state/mutation` package from the Windows and race jobs.
- Added the `sift-code 1.0.4` vs `Reasonix v2.61.0` efficiency benchmark to the READMEs and guide (`docs/guide/benchmarks.html`).

### v1.0.4 pull request body

| Section | Content |
| --- | --- |
| Cause | History recall reset the caret on multi-line prompts, dead packages from the upstream fork added maintenance overhead, and users needed published token and cost numbers against upstream Reasonix. |
| Blast radius | TUI composer input and history recall, i18n catalog, config retired keys, CI workflow, READMEs, and the HTML user guide. |
| Neighbouring behaviours tested | Multi-line recall cursor tests, i18n catalog parity, config preservation and retired-key tests, `gofmt`, `go vet`, and `make test`. |
| Why this layer | Caret capture and restore live in the TUI `model` beside `recall`, and dead packages were removed at package boundaries rather than stubbed. |

## v1.2.1 release notes

`v1.2.1` adds `/commit` and `/push`, a built-in `github` skill, and an OSINT and LLM red team tool suite on top of `v1.2.0`.

**Changes**

- Added the `/commit` slash command. It drafts a message from the staged changes and shows a review before anything is recorded. A message you type is used as written with no model call, and files that look sensitive or hold secrets default the choice to Cancel.
- Added the `/push` slash command. It shows what would be pushed and where, and pushes once you confirm. A branch with no upstream is offered as a `git push -u` command instead.
- Added the built-in `github` skill for commits, pull requests, CI status, and repository checks with `git` and `gh`.
- Added `osint_lookup` (RDAP, certificate transparency, Wayback, and email posture checks for SPF, DMARC, and CAA), `subfinder_scan`, `media_metadata`, and `osint_board`, plus the `builtin:osint` composition.
- Added `garak_scan` for probing an LLM endpoint with garak, and the `sift-code garak` and `sift-code osint` commands for setup, status, and scope.
- Added `sift-code ffuf status` and `sift-code ffuf scope` to manage what `ffuf_fuzz` may reach.
- Changed `osint_lookup` to follow SPF `redirect=` records and to stop on include loops.
- Changed the `ctf-osint` and `osint-recon` skills to use the new tools and a fixed tool allow list.
- Added `[sift.osint]` and `[sift.garak]` settings. Their scope lists live in the user config only and project files cannot change them.
- Updated the user guide in English and Chinese, the install examples in both READMEs, and the supported version in `SECURITY.md`.

**Upgrade notes**

- Nothing changes until you use the new commands. `osint_lookup` with `rdap`, `ct`, or `wayback` and `garak_scan` ask before contacting a target that is not in scope.

### v1.2.1 pull request body

| Section | Content |
| --- | --- |
| Cause | Committing and pushing needed a manual detour out of the TUI, and the OSINT and LLM red team work had no tools, scope settings, or composition of its own. |
| Blast radius | The TUI slash menu and composer, the commit controller and `serve` commit route, the skill catalog, the `internal/tools/sift` adapters, the `[sift]` config section and settings registry, the `sift-code` subcommands, the user guide, and the READMEs. Default coding sessions keep their tool surface. |
| Neighbouring behaviours tested | Commit review with sensitive files and secret content, a typed message with no model call, push preview and the no upstream path, skill embedding and indexing, SPF redirect and loop handling, scope parsing, composition tool lists, and the i18n catalog parity tests. |
| Why this layer | Commit and push logic sits in the controller so every frontend shares one path and the TUI only renders the review. Scope and keys stay in the user config where no project file can reach them. |

## v1.2.2 release notes

`v1.2.2` adds opt-in adaptive effort, the `/usage` slash command, `browser_scan`, `web_inspect`, `oob_probe`, embedded `ffuf_fuzz` wordlists, and threat model tracking on top of `v1.2.1`.

**Changes**

- Added opt-in `[agent] adaptive_effort` in the user config. On official DeepSeek at default low effort it raises to `max` once per turn after 2 consecutive failed edits or 10 rounds without visible progress. An effort the user picked is never changed.
- Replaced the `v1.2.0` rule that dropped to low after simple steps because alternating effort levels misses the prompt cache on DeepSeek.
- Added per-request DeepSeek effort support and automatic output budget selection in `internal/model/anthropic`.
- Added the `/usage` slash command and `serve` usage report route showing session requests, tokens, cache hits, cost by source, and balance.
- Added `browser_scan` for live web targets inside a headless browser behind an egress proxy that allows only approved hosts, disables WebRTC non-proxy UDP, and refuses sensitive input.
- Added `web_inspect` for offline GraphQL introspection, OAuth and OIDC callback audits, cookie flag and entropy checks, and JWT inspection with no network calls.
- Added `oob_probe` as an optional out-of-band callback receiver configured under `[sift.oob]` (`listen_addr` and `public_base_url`) with random tokens and bounded redacted callback logs.
- Added embedded wordlists for `api`, `params`, `paths`, and `subdomains` under `internal/tools/sift/wordlists/` for `ffuf_fuzz`.
- Added `threat_model`, `threat_model_amendment`, and `test_object` records to `automated_record` and the `automated_state` view in `engagement_log`, and updated the `automated-pentest` skill guidance.
- Updated `sift-code doctor sift`, the user guide in English and Chinese, the install examples in both READMEs, and the supported version in `SECURITY.md`.

**Upgrade notes**

- Nothing changes until you opt in. `adaptive_effort` stays off by default, and `oob_probe` stays disabled until `[sift.oob] listen_addr` is set in your user config.

### v1.2.2 pull request body

| Section | Content |
| --- | --- |
| Cause | Alternating effort levels broke DeepSeek prompt cache reuse, session usage had no quick slash summary, and active web testing needed a scoped browser tool, offline inspection, an optional OOB receiver, built-in wordlists, and structured threat model records. |
| Blast radius | `internal/model/anthropic`, `internal/runtime/agent`, `internal/assembly/boot`, `/usage` in CLI, serve, and TUI, `internal/tools/sift` (`browser_scan`, `web_inspect`, `oob_probe`, `ffuf_fuzz`, `automated_*`), `[agent]` and `[sift.oob]` config, `doctor sift`, the `automated-pentest` skill, the user guide, and READMEs. |
| Neighbouring behaviours tested | Adaptive effort escalation and cache tests, `/usage` report and TUI command tests, browser proxy launch and scan tests, `web_inspect` and `oob_probe` unit tests, automated threat model and test object tests, config and doctor tests, `gofmt`, `go vet`, and `repolint`. |
| Why this layer | Effort escalation lives in the agent loop with cache-aware provider wiring in `internal/model/anthropic`, usage reporting is built in the controller so serve and TUI share one payload, and the new web tools and wordlists stay inside `internal/tools/sift` under the existing scope and approval gates. |

## v1.2.3 release notes

`v1.2.3` adds offline binary analysis through `zword_inspect`, exposes `grep` on the core tool surface, tightens `read_file` deduplication, strips noisy terminal escapes from shell output, and refreshes both READMEs with the `sift-code 1.2.0` DeepSeek Flash cost benchmark.

**Changes**

- Added `zword_inspect` for fast offline read-only reverse engineering through the `zword` CLI (`ZWORD_BIN` or `PATH`) with persistent store caching under the cache directory and sandboxed execution across `overview`, `find_function`, `function_at`, `decompile`, `callers`, `callees`, `xrefs`, `caller_args`, `find_string`, `search_bytes`, `diff`, and `emulate`.
- Added `zword_inspect` to the `sec-triage` and `operator` compositions.
- Promoted `grep` into `CoreProviderToolNames()` so sessions can search files directly without `use_capability`, and updated the boot, effect, and tool contract surface tests.
- Added line-level truncated SHA-256 deduplication in `FileViews` (capped at 4000 lines per file) and lowered `readFileDedupMinBytes` from 2048 to 512 bytes so repeated overlapping reads stay compact while mismatches drop stale entries.
- Added `cleanShellOutput` in `internal/tools/shellrun` to strip ANSI CSI and OSC escape sequences and collapse bare carriage-return progress overwrites while keeping CRLF line endings intact.
- Updated the efficiency benchmark section in both `README.md` and `README.zh-CN.md` with the `sift-code 1.2.0` vs `Reasonix v2.61.0` results from 22 December 2026 (−16.31% total tokens and −6.10% cost on DeepSeek Flash), bumped install examples and `SECURITY.md` to `v1.2.3`, and updated the landing page version banners.

**Upgrade notes**

- Existing configs keep working with no changes. `zword_inspect` only activates when `zword` is installed and available via `ZWORD_BIN` or `PATH`.

### v1.2.3 pull request body

| Section | Content |
| --- | --- |
| Cause | Binary triage needed a faster offline alternative to headless Ghidra, `grep` required an extra `use_capability` hop, overlapping `read_file` calls and ANSI/CR shell progress output inflated prompt tokens, and both READMEs still showed the `1.0.4` benchmark numbers. |
| Blast radius | `internal/tools/sift` (`zword_inspect`), `internal/assembly/boot`, `internal/contract/agentcomposition/builtins.json`, `internal/tools/builtin` (`fileviews.go` and `readfile.go`), `internal/tools/shellrun`, `README.md`, `README.zh-CN.md`, `SECURITY.md`, `docs/index.html`, `docs/zh-CN/index.html`, and `docs/SIFT_RELEASE.md`. |
| Neighbouring behaviours tested | `zword_inspect` unit and effect tests, `fileviews` line-dedup tests, `shellrun` output-cleaning tests, boot/effect/tool-contract surface tests, `gofmt`, and `go vet`. |
| Why this layer | Sandboxed `zword_inspect` sits with the other reverse-engineering adapters in `internal/tools/sift`, `grep` joins `CoreProviderToolNames()`, line-level dedup lives beside range dedup in `FileViews`, and output stripping runs inside `shellrun.RunForeground` so every caller benefits. |

## Verification

1. `gh release view v0.8.0` MUST list the seven assets: four `.tar.gz`, two `.zip`, & `SHA256SUMS`.
2. A fresh install MUST report the new version:

```sh
VERSION=v0.8.0 INSTALL_DIR="$(mktemp -d)" bash -c 'curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash && "$INSTALL_DIR/sift-code" --version'
```

3. An existing `v0.7.0` install MUST see the release with `sift-code upgrade --check`.

## Recovery

| Failure | Action |
| --- | --- |
| A gate or CI fails before the merge | Fix on the branch & amend; MUST NOT tag. |
| An asset is missing or wrong after publishing | Delete the asset with `gh release delete-asset`, rebuild with `make release-assets` from the tag, & upload again. |
| The binaries report the wrong version | The tag was missing when `make release-assets` ran: delete the release assets, check out the tag, & rebuild. |
| The release itself is broken | Mark it a pre-release or delete it with `gh release delete v0.8.0`; delete the tag only if nobody has installed it. |

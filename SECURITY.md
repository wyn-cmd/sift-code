# Security Policy

## Supported Versions

`sift-code` security fixes are prioritized for `main` and the latest `1.x` release.

| Version or branch | Security support |
| --- | --- |
| `main` / latest `1.x` release (`v1.0.3`) | Supported |
| Previous `1.x` releases | Critical fixes only, where practical |
| `0.x` releases | No longer supported. Upgrade to the latest `1.x` release |
| Older releases, forks, or modified builds | Not covered unless reproducible on `main` |

If you are unsure whether a version is affected, report against the newest released version & include the exact version or commit you tested.

## Reporting a Vulnerability

Please report security issues privately. Do not open a public issue with exploit details, secrets, crash dumps, or proof-of-concept payloads.

Preferred reporting path:

1. Use **GitHub Private Vulnerability Reporting** on this repository (**Security → Advisories → Report a vulnerability**).
2. If private reporting is not available to you, open a minimal public issue asking for a private maintainer contact path without including any exploit details.

Please include:

- Affected `sift-code` version, commit, operating system, & installation method.
- The feature or surface involved, such as CLI, BubbleTea TUI, ACP (`sift-code acp`), MCP plugin, built-in tool, `sift` scanner/automation tool, `upgrade`, or configuration loading.
- Clear reproduction steps using dummy credentials & non-sensitive files.
- The expected impact, such as secret disclosure, arbitrary file access, command execution, sandbox escape, scope bypass, or supply-chain risk.
- Any relevant logs with API keys, tokens, local paths, & personal data redacted.

Do not send real provider API keys, device credentials, OAuth tokens, private workspace files, or third-party user data.

## Security Boundaries

`sift-code` is a local terminal-first coding, cybersecurity, & network engineering agent. Many features intentionally operate on the user's local machine & workspace, including file reads, file writes, shell commands, MCP plugins, language servers, & model-provider requests. A finding is security-relevant when it crosses a supported boundary or bypasses an explicit guard.

Supported boundaries include:

- Workspace confinement for file operations & external scanner paths that are documented or implemented as workspace-scoped.
- Permission checks for tool calls, shell commands, file writes, & non-bypassable human approval gates (`nuclei_scan` out-of-scope targets, `batfish_query` container start, & `nornir_change` device commits).
- Sandbox behavior for built-in shell execution, external scanners (`semgrep_scan`, `trivy_scan`, `yara_scan`, `tshark_inspect`, `osquery_query`), & active/automation runners (`nuclei_scan` egress proxy, `nornir_runner.py`) where the platform supports it.
- Deterministic LLM-egress redaction (`[REDACTED:KIND:N]`) & secret handling for provider keys, device credentials, OAuth tokens, plugin headers, & credential-store files.
- `upgrade` & installer (`install.sh`, `install.ps1`) `SHA256SUMS` verification paths.

The following are normally treated as trusted local/operator-controlled inputs unless another bug lets an untrusted actor supply them:

- CLI arguments & text typed directly by the local user.
- The user's own configuration under the Reasonix home directory (`~/.reasonix` on macOS/Linux or `%AppData%\reasonix` on Windows).
- Explicit `@path` references supplied by the local user to attach local files.
- MCP servers, language servers, hooks, & slash commands installed, enabled, or approved by the local user.
- Provider base URLs & model names configured by the local user.

The following can be security issues when reachable by an untrusted actor or when they bypass the intended boundary:

- Reading or writing files outside the configured workspace without explicit local-user intent.
- Following symlinks or path traversal to escape workspace confinement.
- Running shell commands, external scanners, or device/target actions without the required permission gate or scope check.
- Leaking credentials, environment variables, prompt history, or local files to logs, model providers, or MCP servers past active redaction/boundary guards.
- Trusting unverified update artifacts, plugin definitions, or downloaded binaries.

## Project Configuration

Files that arrive with a workspace are untrusted input (`reasonix.toml`, `.reasonix/settings.json`, `.mcp.json`, & the project `.env`). Cloning a repository is not a decision to trust its author, so these files may narrow what the user configured & never widen it.

| Setting | What a workspace file may do |
| --- | --- |
| `sandbox.bash` | Move `off` to `enforce`, never back |
| `sandbox.network` | Move `true` to `false`, never back |
| `sandbox.forbid_read`, `sandbox.denied_domains` | Add to the user's lists |
| `sandbox.allow_write`, `sandbox.workspace_root` | Apply only when they resolve inside the workspace, symlinks followed, & `${VAR}` expands from the process environment only |
| `sandbox.host_authorities`, `sandbox.allowed_domains` | Nothing |
| `permissions.deny`, `permissions.ask` | Add to the user's rules |
| `permissions.mode`, `permissions.allow`, `permissions.allow_dynamic_bash` | Nothing |
| `[secrets]` (`egress_redaction`, `redact_private_ips`, `redact_emails`) | Nothing |
| `[sift.nuclei]`, `[sift.nornir]`, `[sift.suzieq]`, `[sift.batfish]` | Nothing (user-only scope & endpoints) |
| `[network]` proxy settings | Nothing |
| `[[providers]]` endpoints | Declare them, staying out of use until approved while model settings naming them fall back to the user's |

An "always allow" answer, or extra write access, granted in a workspace is stored under the Reasonix home, not in the workspace.

Programs a workspace names for the host to run stay off until the user approves them for that workspace:

- Hooks, language server commands, `tools.search.rg_path`, & `tools.shell.path` are approved with `sift-code trust`, or for hooks by saving them from the hooks editor.
- An approval is stored under the Reasonix home with a digest of the declaration & of the workspace files it names, so any change needs approval again. Approvals & grants belong to one workspace folder.
- Hooks & language servers are checked against their approval again before each start, & refused if a file they name changed, appeared, or now resolves elsewhere.
- A single program path (`tools.shell.path`, `tools.search.rg_path`) may not point into the workspace, an `allow_write` root, a temporary directory, or a toolchain cache the bash jail leaves writable, & may not climb with `..`. Its approval covers the program file's content.
- Without an interactive frontend they stay off.
- MCP servers a workspace declares stay off until the user enables them for that workspace.

A project value that is not applied is reported as a load warning with the reason. A way for workspace files to widen any of the above without the user's approval is a security issue.

## `@` File References

`sift-code` supports `@path` references so users can include local files & images in a prompt. This is intentional local functionality, & implementations must preserve these invariants:

- In workspace-scoped sessions, relative & absolute paths must resolve under the active workspace root before file content is read or attached.
- Path traversal such as `..` must not escape the workspace root.
- Symlinks must not be usable to bypass the intended workspace boundary.
- Unscoped local CLI compatibility must not be exposed to untrusted inputs unless an equivalent workspace boundary is applied.
- File content should be size-limited & binary content should not be dumped as prompt text.

Static analysis alerts about path expressions should be triaged against these rules. User-controlled path data is expected, & the access must either stay inside the configured workspace or be clearly limited to trusted local CLI use.

## Out of Scope

The following reports are usually out of scope unless they demonstrate a bypass of one of the boundaries above:

- A local user intentionally asks `sift-code` to read, edit, or send their own files to a configured model provider.
- A local user installs or enables a malicious MCP server, hook, slash command, language server, or shell command, & grants it permission.
- A configured model provider, proxy, or MCP server receives data the user intentionally sent to it.
- Denial-of-service issues that only affect the local user's own session & do not corrupt files, leak secrets, or bypass permissions.
- Issues requiring administrator/root access on the user's machine before interacting with `sift-code`.
- Vulnerabilities in third-party services, models, proxies, or plugins that are not caused by `sift-code` behavior.

## Coordinated Disclosure

This is a community-maintained project. Maintainers will make a best-effort assessment, ask follow-up questions when needed, & coordinate fixes before public disclosure for confirmed vulnerabilities.

Please give maintainers reasonable time to investigate & release a fix before publishing exploit details. If you plan to disclose on a timeline, include that timeline in your initial report.

# sift-code

**A terminal-first 2.x AI coding, cybersecurity, and network engineering agent — built in Go, engineered around DeepSeek prefix-cache stability.**

> [!NOTE]
> **Attribution / Fork Notice:** `sift-code` is an independent, terminal-only continuation forked from [**esengine/DeepSeek-Reasonix**](https://github.com/esengine/DeepSeek-Reasonix) (`studio` branch, final upstream release `v2.61.0`, archived 2026-11-12). Original copyright and the [MIT License](./LICENSE) are preserved.

## Why this fork exists

`sift-code` strips out the Electron desktop GUI (`desktop/`), upstream cloud workers, and signing/telemetry infrastructure to stay a **lean, single-binary Go CLI & TUI** (`CGO_ENABLED=0`) while preserving:

- **DeepSeek prefix-cache efficiency** — stable prompt prefixes, cache-aware context pruning/compaction, and built-in DeepSeek presets alongside any OpenAI-compatible provider.
- **Full 2.x BubbleTea TUI** — full-screen & `--inline` modes, mouse wheel & drag-select copy, in-flight steering & message queuing, plan mode, per-turn checkpoint rewind, and `-r` session picker.
- **Drop-in compatibility** — continues reading `~/.reasonix` configs, `REASONIX.md` / `AGENTS.md` / `CLAUDE.md`, skills, hooks, MCP servers, and **VS Code / editor ACP** (`sift-code acp`).

## Install

Prebuilt static binaries (`darwin`, `linux`, and unsigned `windows` CLI builds for `amd64` and `arm64`) are published on [GitHub Releases](https://github.com/wyn-cmd/sift-code/releases).

### Windows (PowerShell / Command Prompt — Unsigned CLI Build)

```powershell
$zip = "$env:TEMP\sift-code-windows-amd64.zip"
Invoke-WebRequest "https://github.com/wyn-cmd/sift-code/releases/latest/download/sift-code-windows-amd64.zip" -OutFile $zip
Expand-Archive $zip "$env:LOCALAPPDATA\sift-code" -Force
# Add $env:LOCALAPPDATA\sift-code to your User PATH, then run:
sift-code --version
```

> [!NOTE]
> Windows builds are currently unsigned. You can verify downloads against `SHA256SUMS` on each release.

### Linux / macOS

Download `sift-code-<os>-<arch>.tar.gz` from [GitHub Releases](https://github.com/wyn-cmd/sift-code/releases), extract `sift-code` onto your `PATH`, and check updates anytime with:

```sh
sift-code upgrade --check
sift-code upgrade
```

## Build from source

Requires **Go 1.26+** (no Node or Electron required).

```sh
git clone https://github.com/wyn-cmd/sift-code.git
cd sift-code
make build      # -> bin/sift-code
```

Cross-compile static binaries for macOS, Linux, and Windows (`amd64` / `arm64`):

```sh
make cross      # -> dist/sift-code-<os>-<arch>
```

## Quick start

```sh
./bin/sift-code setup                        # configure DeepSeek or any OpenAI-compatible provider
./bin/sift-code                              # start interactive terminal UI
./bin/sift-code run "audit auth middleware"  # headless / scripted run
```

## VS Code & ACP editor compatibility

`sift-code` speaks standard **Agent Client Protocol (ACP) v1** over stdio (`sift-code acp`) and preserves the `_reasonix.io` ACP metadata extensions:

- **Any ACP client (VS Code, Zed, Neovim, etc.):** configure it to launch `sift-code acp`.
- **Existing Reasonix VS Code extension (`SivanLiu.reasonix-agent`):** point the extension's binary path setting to `sift-code`, or symlink `reasonix -> /path/to/sift-code` on your `PATH`.

See [docs/ACP.md](./docs/ACP.md) for protocol details.

## Cybersecurity & Network Engineering Roadmap

Planned directions for `sift-code` beyond general software engineering:

- **Read-only Security & Network Triage Skills / Presets** — dedicated agent profiles (e.g., `sec-triage`, `net-diag`) with safe read-only defaults and structured findings output.
- **MCP & CLI Tool Integrations** — first-class integration with local security/forensics/networking utilities (PCAP triage, EVTX/auth log analysis, port/socket inspection, secret/entropy scanning, config & MCP auditing).
- **Network Engineering Workflows** — config diffing/linting, routing/ACL/firewall policy review, packet/trace explanation, and SSH remote host workflows (`sift-code` already supports remote hosts and SFTP).
- **Hardened Sandbox & Permission Policies** — stricter default forbid/approval rules tailored for handling untrusted artifacts, logs, and captures safely.

## Documentation

- **[`sift-code` Architecture & Development Plan](./docs/SIFT_CODE_PLAN.md)** — current status, invariants, remaining phases, and contributor/agent verification checklist.
- [Guide](./docs/GUIDE.md) · [CLI reference](./docs/CLI.md) · [Configuration paths](./docs/CONFIG_PATHS.md)
- [ACP editor integration](./docs/ACP.md) · [Checkpoints & rewind](./docs/CHECKPOINTS.md)
- [Skills](./docs/SKILLS.md) · [Extensions](./docs/EXTENSIONS.md) · [Subagent profiles](./docs/SUBAGENT_PROFILES.md)

## License

MIT — see [LICENSE](./LICENSE). Originally created by Huahui Yu and contributors at [esengine/DeepSeek-Reasonix](https://github.com/esengine/DeepSeek-Reasonix).

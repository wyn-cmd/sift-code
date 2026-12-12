# Reasonix Guide

<a href="../README.md">README</a>
&nbsp;·&nbsp;
<a href="./GUIDE.zh-CN.md">简体中文</a>
&nbsp;·&nbsp;
<a href="./SPEC.md">Spec</a>

> Day-to-day configuration & usage. For the engineering contract & internals
> (data types, registries, package layout, roadmap), see the **[Spec](./SPEC.md)**.

## Contents

- [Configuration](#configuration)
- [Billing & display currency](./BILLING.md)
- [CLI reference](./CLI.md)
- [Environment variables](#environment-variables)
- [Configuration paths](./CONFIG_PATHS.md)
- [Reasoning language](./REASONING_LANGUAGE.md)
- [Task contracts & pause policy](./TASK_CONTRACT.md)
- [Custom OpenAI-compatible providers](#custom-openai-compatible-providers)
- [Hooks](#hooks)
- [Desktop hooks](#desktop-hooks)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Permissions & sandbox](#permissions--sandbox)
- [Capability diagnostics](#capability-diagnostics)
- [Plugins (MCP)](#plugins-mcp)
- [Slash commands](#slash-commands)
- [Embedded documentation retrieval](#embedded-documentation-retrieval)
- [@ references](#-references)
- [Two-model collaboration](#two-model-collaboration)
- [Cross-project task dispatch](#cross-project-task-dispatch)
- [Letting the model change a setting](#letting-the-model-change-a-setting)
- [Google Gemini, native (experimental)](#google-gemini-native-experimental)

## Configuration

Resolution order: **flag > `./reasonix.toml` > the user config file >
built-in defaults**. Starting with **Reasonix v1.8.1**, the user config lives at
`~/.reasonix/config.toml` on macOS/Linux &
`%AppData%\reasonix\config.toml` on Windows; see
[Configuration paths](./CONFIG_PATHS.md) for migration & related data paths.
Fields marked user/global only are not overridden by `./reasonix.toml`.
Provider entries name secrets with `api_key_env`, while the secret values live in
Reasonix's global `<Reasonix home>/.env`, shared by CLI & desktop. Project
`.env`, home `.env`, inherited shell environment variables, legacy credentials,
& the OS keyring are not provider-key runtime fallbacks; legacy credentials are
only migration sources. Project `.env` still feeds workspace-scoped,
non-provider `${VAR}` expansion for MCP/plugin settings without importing
provider keys or Reasonix control variables. See
[Configuration paths](./CONFIG_PATHS.md) for the full `config.toml` & `.env`
structure.

For the desktop & CLI usage of visible reasoning language, see
[Reasoning language](./REASONING_LANGUAGE.md).

```toml
default_model = "deepseek-flash"   # executor; set [agent].planner_model to add a planner
# language    = "zh"               # ui language; empty = auto-detect from $LANG / $REASONIX_LANG

[ui]
# shortcut_layout = "desktop"      # classic|desktop; compatibility setting
# cursor_shape = "bar"             # block|underline|bar; CLI/TUI text cursor
show_turn_usage = false             # hide per-request token/cost receipts in the TUI; default true

[agent]
reasoning_language = "auto"      # visible reasoning text: auto|zh|en
# plan_mode_read_only_commands = ["gh issue view"]   # legacy compatibility only; Plan bash now uses Permissions
# planner_model = "deepseek-pro"      # optional low-frequency planner
# subagent_model = "deepseek-pro"     # optional default for runAs=subagent skills
# subagent_models = { review = "deepseek-pro", security_review = "deepseek-pro" }
# max_subagent_depth = 8              # nested delegation depth; a named stop against runaway recursion, 0 removes it; set 1 for the single-layer boundary (user config only)
# max_subagent_concurrency = 0        # session-wide sub-agent concurrency (task/fleet/skills); 0 = no limit (user config only)
# max_parallel_writers = 0            # concurrent writers with non-overlapping write_paths; 0 = no limit, write claims keep writers apart (user config only)
# max_side_sessions = 0              # side conversations open at once; 0 = no limit (user config only)
# max_provider_retries = 10          # retries of a failed provider connection before the turn stops; 0 = keep trying until cancelled (user config only)
# max_queued_inputs = 0              # prompts waiting in a session's queue; 0 = no limit, the queue's byte limits still apply (user config only)
# max_subagent_steer_bytes = 16384    # bytes in one message of guidance to a running sub-agent, which keeps one message from filling its context; 0 = no limit (user config only)
# max_subagent_steers_per_minute = 30  # messages of guidance per minute to one running sub-agent, a stop for a loop; 0 = no limit (user config only)
# write_lease = "strict"              # user file only; default optimistic: a writer that declares no path (bash, MCP) does not hold the whole workspace; strict makes it hold it
# write_lease_max_wait_minutes = 0    # minutes a write waits behind another session's claim before it fails with workspace.claim_timeout; 0 (default) = wait as long as the turn lasts, 120 is a sensible limit (user config only)
# subagent_claims = "strict"          # user file only; default optimistic: a sub-agent that declares no write_paths holds only the path it is writing; strict makes it hold the whole workspace
# plan_approval = "auto"             # user file only; a submitted plan starts executing without the approval click, and the transcript says so; default ask
# default_mode = "plan"              # user file only; a new conversation starts in plan mode (a resumed one keeps its own; Settings has a switch); default normal
# compact_ratio = 0.90             # sole auto trigger; presets 0.70 / 0.80 / 0.90
# max_output_tokens = 0            # recommended: automatic (DeepSeek default high → ~64K; not unlimited)
# max_output_tokens = 32768        # ordinary coding / cost control
# max_output_tokens = 65536        # heavy reasoning / long tool loops
# max_output_tokens = 131072       # only after repeated finish_reason=length
# max_output_tokens never changes compact_ratio; only the final send-time clip does

[[providers]]
name        = "deepseek-flash"
kind        = "anthropic"
base_url    = "https://api.deepseek.com/anthropic"
model       = "deepseek-flash"
api_key_env = "DEEPSEEK_API_KEY"
web_search  = true
# also preset: deepseek-pro
# idle_timeout_seconds = 300   # per-provider stream idle watchdog; how long a call may send nothing before it is read as dropped (default 300s; a silent pre-header wait is retried once, so up to ~2×)

[tools]
enabled = []   # omit/empty = all built-ins
# disabled = ["web_fetch", "ask"]   # removed from every request by name, framework and MCP tools included; a call to one is refused with the reason; a tool the host itself reads (todo_write, complete_step, await_user, conclude_blocked, update_goal, use_capability) stays on and a warning says which; a project file can only add names, and Settings lists those as turned off by the project; Settings has a switch per tool; applies to conversations opened afterwards
bash_timeout_seconds = 120   # foreground safety cap; set 0 for no tool-local cap
protect_changed_files = true   # refuse a whole-file write over a change made since the agent last read or wrote the file
browser_tools = true   # built-in browser tools; the browser starts on first use
# mcp_resources = true  # user file only; a read_mcp_resource tool for resources a connected MCP server lists or builds from its declared templates (a {+x} template is wide: read the full address on the card before approving); asks first; default off
# web_search_backends = ["searxng"]  # user file only; ordered chain for web_search
# searxng_url = "http://localhost:8888"  # your own SearXNG instance
mcp_startup_timeout_seconds = 30   # background initialize + tools/list safety cap
mcp_call_timeout_seconds = 300   # default MCP call safety cap; per-plugin/tool overrides may raise it

[tools.system_one]
api_key_env = "TYPESAFE_API_KEY" # optional TypeSafe AI System One decision protocol
model = "jev-latest"
# base_url = "https://api.typesafe.ai"

[tools.system_one.laya]
local = false                      # true: run the official Python SDK locally (`pip install laya`)
python = "python"                  # interpreter containing the laya package
model = "auto"                     # auto|english|multilingual|typed-decisions
# http_base_url = "http://127.0.0.1:8080" # self-hosted POST /v1/systemone gateway
# http_api_key_env = "LAYA_API_KEY"       # optional gateway Bearer token

[environment]
enabled = true   # inject a stable startup summary of OS, shell, and common tools
offline = false  # set true when outbound network access is unavailable; prevents futile retries
# [environment.tools]
# go = "/opt/homebrew/bin/go"   # optional explicit trusted path; workspace-local paths are not auto-executed

[skills]
# paths = ["~/my-skills", "../shared/skills"]   # extra custom skill roots
# excluded_paths = ["~/.agents/skills"]         # hide convention roots without deleting folders
# disabled_skills = ["review"]                  # hide skills until /skill enable <name>
# suppress_warnings = true                      # quiet non-fatal skill loading warnings; doctor still reports issues

[permissions]
mode  = "ask"                                # writer fallback when no rule matches: ask|allow|deny
deny  = ["Bash(rm -rf*)", "Bash(git push*)"] # hard-blocked in every mode
allow = ["Bash(go test:*)"]                  # never prompted

[sandbox]
# workspace_root = ""          # file-writers confined here; empty = current dir
# allow_write    = ["/tmp"]    # extra dirs write_file/edit_file/multi_edit/move_file may touch
# forbid_read    = ["${HOME}/.ssh"]   # paths the agent must not read or list
# allow_devices  = ["/dev/nvidia*"]   # host device nodes bound into the Linux bash sandbox (user config only)
# egress_unlisted = "allow"    # unattended long tasks (user config only): hosts outside allowed_domains pass without asking, said once each; denied_domains still refuse

[peers]
# enabled = true               # your sessions on this machine can message each other; unpaired messages wait for the receiving session's user to approve them; also a switch in Settings, applied at the next turn (user config only)
# dispatch = true              # the model may hand a task to a session in another of your projects, via dispatch_to_project (the session it opens sends its final answer back on its own), and ask you to open folders as projects with open_projects (one card lists every path; nothing is added or trusted until you approve it, and no mode answers it for you, except the open_nested switch below); needs enabled; turning it on is your consent for those sessions' tasks and replies, no card, and a project in your sidebar you have not decided about is trusted by being named; the opened session keeps the sender's model, preset, approval mode and planning, so a YOLO sender opens a YOLO session that answers the target project's ask rules too (deny rules still hold) (user config only)
# max_dispatch_depth = 1       # how many sessions deep a dispatch may chain; 0 removes the ceiling (user config only)
# max_dispatched_sessions = 8  # sessions one session may keep open from its dispatches; 0 removes the ceiling (user config only)
# open_nested = false          # open_projects adds folders inside the session's own workspace without a card; also a switch in Settings (user config only)
# release_projects = []        # projects that take messages from your other sessions without the card; their own approvals and sandbox still apply; they start over a pause the host set itself (session switch, unreadable @ reference, reopen) but never over one you pressed (user config only)

[mods]
# enabled = false              # run the hooks module of installed Claude Code mods; full trust, no sandbox (user config only)
# hook_budget_ms = 0           # one hook's own running time in milliseconds; 0 keeps 10000 (user config only)

[desktop]
# max_workspaces = 0           # most projects the sidebar remembers; 0 = no limit (user config only)
# session_ref_tokens = 8000     # most tokens one referenced past conversation (@session:<id>) adds to a message; 500..200000

[[plugins]]
name    = "example"
command = "reasonix-plugin-example"
startup_timeout_seconds = 60   # optional initialize + tools/list cap
call_timeout_seconds = 600   # optional per-server MCP call timeout
tool_timeout_seconds = { "generate_video" = 1800 }   # optional raw MCP tool names
```

For the full schema & every field's contract, see [`SPEC.md` §5](./SPEC.md#5-configuration-toml).

The startup tool summary reuses a trusted snapshot in the current Reasonix data
directory for up to 24 hours. Probes refreshed by another data directory do not
replace that valid snapshot.

On expiry, transient probe failures retain previous
successful observations, keeping the system prefix stable across rebuilds &
restarts; definitive changes, such as a removed tool, are adopted on refresh.

Installed & project-configured MCP servers need no per-tool trust
list. The dedicated two-model Planner may use every non-destructive MCP tool,
even when the server omits `readOnlyHint`; strict read-only sub-agents still
require `readOnlyHint: true` & no `destructiveHint`.

`[agent].plan_mode_read_only_commands` is also retained for config round trips,
but the main Plan workflow no longer has a separate bash allowlist or trust
prompt. Bash classification & approval use the same Permissions rules in Plan
& Standard mode; the Sandbox remains the filesystem, process, & network
boundary. Dedicated planner & read-only subagent runners keep their own strict
read-only tool registry & foreground-command classifier.

### Environment variables

Most day-to-day settings belong in `config.toml` or the global Reasonix `.env`
described above. The variables below are process-level advanced switches; set
them before launching Reasonix. Project `.env` files are not a runtime source for
Reasonix control variables.

To hand extra variables to every command the `bash` tool runs, set the
user-global `[tools.shell.env]` table in `config.toml` (for example
`BASH_ENV`). It is applied over the inherited environment; a project
`reasonix.toml` cannot set it, so a cloned repository cannot inject variables
into your commands.

A preset is not scoped to a command you asked for: `BASH_ENV` is sourced before
*every* bash command, including the ones the host classifies as read-only & the
ones it runs as verification.

So keep it side-effect free & outside the workspace's writable roots: anything
it writes can invalidate what a verification just proved. The table reaches the
local bash tool only; `reasonix review` builds its own
sandbox & does not carry it.

### Trace export (OpenTelemetry)

Reasonix can hand each turn to your own observability stack as OpenTelemetry
GenAI traces. It is off, & nothing leaves the machine, until your user config
switches it on & names a collector:

```toml
[observability.otlp]
enabled = true
endpoint = "http://localhost:4318"   # OTLP/HTTP; /v1/traces is appended
header_name = "Authorization"        # optional: the header carrying a credential
header_env = "OTEL_EXPORTER_AUTH"    # the variable holding its value, never the value
service_name = "reasonix"            # optional
```

- **What is sent.** One trace per turn: an `invoke_agent` span, a `chat` span per
  model attempt (provider, model, token counts, finish reason), & an
  `execute_tool` span per tool call (tool name, failure class), nested under the
  tool that delegated the work.
- **What is never sent.** Prompts, answers, tool arguments, & results, file
  paths & error text. Spans are built from typed event fields through one fixed
  attribute set, & a name that does not look like a name is sent as `unknown`.
- **Who decides.** Only your user config. A repository's `reasonix.toml` cannot
  switch it on or move it; the ignored key is reported at load.
- **Credentials.** `header_env` must be an `OTEL_*` or `REASONIX_OTEL_*` variable, so no
  setting can read an unrelated secret. A credential is refused over plain `http`
  to any host but loopback, the endpoint may not contain user info, & redirects
  are not followed.
- **Failure.** Export never blocks a turn: a slow or dead collector drops spans
  from a bounded queue.
- **Stability.** The upstream conventions are marked Development (read
  2026-10-18); every payload carries `reasonix.semconv_experimental = true` &
  attribute names can change. Not run against a real backend: built against the
  OTLP/HTTP JSON encoding & tested with a local collector.

Studio has the same switches under Settings, Network. A save reaches sessions
opened afterwards.

## Editor integrations over ACP

`reasonix acp` exposes Reasonix as an ACP v1 stdio agent for editors & other
host clients. The dedicated **[ACP editor integration](./ACP.md)** guide covers
startup, capability negotiation, session lifecycle, independent model/work/
collaboration/approval controls, client filesystem & terminal capabilities,
MCP servers, permission requests, & the Reasonix mid-turn steering extension.

## Using Reasonix from DeepSeek Harness

DeepSeek Harness (`dsh`) can delegate a task to Reasonix as a subagent over ACP, with configuration only. [Using Reasonix from DeepSeek Harness](./DSH.md) covers the install through DSH's plugin market or by hand, switching the plugin on, the permission policy, & the limits.

## Custom OpenAI-compatible providers

In the desktop app, open **Settings -> Model -> Access -> Add model service ->
Custom provider** for proxies, aggregators, or self-hosted services that speak
the OpenAI-compatible chat API or Anthropic-compatible Messages API.

For common providers, choose **Add model service -> Recommended preset** instead.
New official DeepSeek entries use the Anthropic-compatible Messages endpoint by
default & enable provider-side `web_search`; the same `DEEPSEEK_API_KEY` works
for both protocols. On startup, Reasonix upgrades unmodified legacy
`deepseek-flash` / `deepseek-pro` entries that still use the official endpoint
& standard key/model settings. Customized official Chat Completions entries
stay unchanged & show an **Upgrade protocol** action in Settings. Proxy
endpoints, custom headers, model lists, & capability overrides are never
migrated automatically. Existing
separately named `deepseek-anthropic` entries remain compatible, but that
redundant preset is no longer offered for new access. Reasonix can prefill editable custom-provider entries for Kimi CN,
Kimi Global,
Kimi Coding Plan, MiMo API, MiMo Anthropic, MiMo Token Plan CN/SGP/AMS, & their
Anthropic-compatible variants, MiniMax CN/Global API, MiniMax CN/Global
Anthropic, GLM CN, Z.AI Global, GLM/Z.AI Coding Plan OpenAI-compatible &
Anthropic-compatible endpoints, OpenCode Go, OpenCode Go Anthropic, OpenCode Go
DeepSeek Anthropic, OpenCode Go DeepSeek Responses, OpenCode Zen
Anthropic, Qwen/DashScope CN/Global, Qwen Coding Plan CN/Global
OpenAI-compatible & Anthropic-compatible endpoints, StepFun OpenAI-compatible
& Anthropic-compatible endpoints, NovitaAI, GMI Cloud, Vercel AI Gateway,
HuggingFace Router, NVIDIA NIM, KiloCode, & Ollama Cloud. Plan names describe
the access/payment route; they include CN/Global only when the provider exposes
distinct regional endpoints. Kimi Coding Plan is therefore a dedicated plan
endpoint, while Kimi direct API is split into CN & Global. The preset path
usually needs only the provider API key: the key value is stored in Reasonix home
`.env`, while `config.toml` stores the endpoint, model list, key
environment-variable name, context window, vision model metadata, proxy bypass
for China-only endpoints, MiniMax `reasoning_split`, GLM/MiniMax thinking
heuristics, Anthropic-compatible Bearer auth where needed, Ollama Cloud
max-effort support, & OpenCode Go per-model reasoning overrides. The dedicated
OpenCode Go DeepSeek Anthropic & DeepSeek Responses presets expose the verified
Flash routes & enable provider-side `web_search` by default; the Responses
variant uses stateless context replay. The existing mixed OpenCode Go Anthropic
preset remains scoped to Qwen & MiniMax so server tools are not sent to
unverified models. DeepSeek Pro remains on the Chat Completions preset because
live Anthropic & Responses requests currently fail in the OpenCode Go upstream
conversion. The OpenCode Go preset includes its native `kimi-k3` subscription
route with image input,
`high`/`max` reasoning effort, & a 1,048,576-token context window. Existing untouched
OpenCode Go preset installs are upgraded automatically; edited model catalogs
are preserved. The Kimi CN & Kimi Global direct-API presets also include
`kimi-k3` with image input, a 1,048,576-token context window, & the official
`low`/`high`/`max` effort scale (default `max`). For the official K3 endpoints,
Reasonix preserves complete assistant messages across turns, sends output limits
as `max_completion_tokens`, & omits K3's fixed sampling parameters. Untouched
legacy Kimi direct-API catalogs are upgraded automatically without changing the
default model; custom catalogs & endpoints are preserved. After adding a
preset, open its provider card if you need to change models, headers, endpoint,
or compatibility settings.

Fill **API address** with the provider endpoint that should receive the standard
chat path. In this mode Reasonix previews & sends chat requests to:

```text
<API address>/chat/completions
```

Enable **Full URL** when the service gives you a complete request URL, for
example `https://gateway.example.com/v1/chat/completions`. Reasonix then sends
chat requests directly to that URL & does not append `/chat/completions`. The
preview under the field shows the exact request URL that will be used.

Model discovery uses the API address to try likely model-list URLs such as
`/models` & `/v1/models`. If the gateway requires a separate model-list
endpoint, open **Compatibility settings** & set `models_url`, for example
`https://gateway.example.com/v1/models`. If discovery is not available, fill the
model list manually.

**Full URL** still uses the OpenAI-compatible chat request body. It does not
switch the request schema to the OpenAI Responses API.

### Compatibility settings

The **Compatibility settings (usually leave unchanged)** section is for gateways
whose authentication, model-list endpoint, or reasoning/thinking request shape
differs from the normal OpenAI-compatible defaults. Leave these fields at their
defaults unless the provider documentation or a proxy error tells you otherwise.
For Anthropic-compatible services, such as some coding-plan endpoints, choose
**Anthropic-compatible** as the connection protocol before saving.

| Field | What it controls | When to change it |
| --- | --- | --- |
| `api_key_env` | The environment-variable name used for this provider's API key. Desktop-saved key values are stored in Reasonix home `.env` under this name; the TOML config stores only the name. | Change it when several providers need distinct keys, or leave it blank for a service that does not require an API key. |
| `models_url` | The URL used only for model discovery. Chat requests still use the API address or Full URL above. | Set it when `/models` or `/v1/models` is not where the gateway exposes its model list. |
| Extra request headers | Static HTTP headers, one `Header: value` per line. | Use for gateways such as OpenRouter that require `HTTP-Referer`, `X-Title`, or similar site headers. Keep bearer/API keys in the key field instead of duplicating them here. |
| Extra request body | A JSON object merged into the top-level chat request body. | Use only for provider-specific flags such as `{"enable_thinking": true}`. Reasonix still owns core fields such as `model`, `messages`, `tools`, `stream`, & `thinking`, & null values are rejected. |
| Authorization: Bearer | For Anthropic-compatible providers, sends the saved API key as `Authorization: Bearer <key>` instead of `x-api-key`. | Enable it only when the gateway documents Bearer auth, such as MiniMax Global or Vercel AI Gateway. |
| Model capability mode | Which reasoning request protocol Reasonix should use for this provider. | Keep **Auto-detect** unless the gateway is misdetected or the model docs require a specific reasoning format. |
| Thinking override | Provider-specific override for `thinking.type`. | Keep **Auto** unless the backend documents `enabled`, `disabled`, or `adaptive`. Unsupported values can make some OpenAI-compatible gateways reject the request. |
| Balance URL | Optional endpoint for wallet/balance lookup. | Set it when the provider exposes a balance endpoint & you want the desktop status bar to show it. The key is sent only to this address & never follows a redirect. |
| Balance format | How that endpoint answers: `deepseek`, `moonshot` or `openrouter` (`balance_format`). | A vendor's own domain (`api.deepseek.com`, `api.moonshot.cn`/`.ai`, `openrouter.ai`) is read in that vendor's format with nothing set. Any other address, a relay for example, must name the format, or it is shown as not configured & the endpoint is not asked. Existing entries on such addresses are written as `deepseek` once, which is how they were always read. Reasonix 1.x rewrites the shared config file without keys it does not know, so a format it dropped is put back at the next start from `provider-keys.json` beside the config, unless you removed it in the connection editor. |
| Context window | The provider-wide token budget Reasonix uses for automatic context cleanup. `0` disables automatic compaction. | Set it to the provider's model context limit; use a per-model override below when selected models differ. |

Each selected model also has an optional **Context window** input. Leave it blank
to inherit the provider-wide value, or enter a positive token count to override
that value for this model. This avoids premature compaction for long-context
models & provider errors for shorter-context models sharing the same endpoint.
Use the context-window limit from the model documentation, not the maximum output
tokens. For example, 128K commonly means `128000`; if the provider documents
`131072`, use that exact value. Values below 16384 show a non-blocking warning
because they can trigger frequent compaction & reduce cache hit rates.

Model capability mode options:

| Option | Effect |
| --- | --- |
| Auto-detect (recommended) | Reasonix chooses the request shape from model capability metadata & endpoint detection. |
| DeepSeek thinking | Uses DeepSeek-style thinking control, including `thinking.type` & DeepSeek-supported reasoning depth. |
| OpenAI reasoning | Uses the standard OpenAI-compatible `reasoning_effort` levels. |
| Plain chat | Sends no reasoning or thinking control fields. Use this for text-only proxies that reject reasoning parameters. |

Thinking override options:

| Option | Effect |
| --- | --- |
| Auto (provider default) | Does not write an explicit provider-level `thinking` override. Reasonix uses the provider/model default behavior. |
| Enabled | Sends `thinking.type = "enabled"` for compatible providers. |
| Disabled | Sends `thinking.type = "disabled"` for compatible providers. On DeepSeek-style providers this also avoids sending a reasoning depth hint. |
| Adaptive (self-adjusting) | Sends or preserves `thinking.type = "adaptive"` only for providers that document adaptive thinking, such as MiniMax-M3-style endpoints. |

Some OpenAI-compatible gateways require non-standard top-level request body
fields. Add them with `extra_body` on the provider entry:

```toml
[[providers]]
name        = "spark"
kind        = "openai"
base_url    = "https://maas-coding-api.cn-huabei-1.xf-yun.com/v2"
models      = ["xopglm52"]
api_key_env = "SPARK_API_KEY"
extra_body  = { enable_thinking = true }
```

`extra_body` is merged into the chat JSON request body. Reasonix keeps core
fields such as `model`, `messages`, `tools`, `stream`, & `thinking` under its
own control.

## Hooks

Reasonix has hooks: shell commands that run at fixed points of the agent loop
& can observe, inject context, or (on two events) veto what is about to
happen. They are separate from permissions: `[permissions]` rules decide
whether a tool call is allowed or prompted, a hook runs your own code.

| Event | Fires | Can block |
| --- | --- | --- |
| `PreToolUse` | before a tool call, after matching; `toolName` & `toolArgs` are in the payload | yes |
| `PostToolUse` | after a tool call (success or failure) | no |
| `PostToolUseFailure` | after a tool call returned an error | no |
| `PermissionRequest` | before an approval prompt is shown | no |
| `UserPromptSubmit` | before a user prompt starts a turn | yes |
| `Stop` / `StopFailure` | when a turn ends / fails | no |
| `SessionStart` / `SessionEnd` | when a session becomes active / is closed or rotated by `/new` | no |
| `SubagentStart` / `SubagentStop` | around a foreground `task` call | no |
| `Notification` | when the agent needs the user's attention | no |
| `PreCompact` | before compaction; stdout becomes extra summary guidance | no |
| `PostLLMCall` | after each model turn; non-empty stdout on exit 0 replaces the stored reasoning text | no |

Hooks are configured in `<Reasonix home>/settings.json` (global) or
`<root>/.reasonix/settings.json` (project). Each event maps to a list of hooks:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "match": "bash",
        "command": "sh ~/.reasonix/hooks/no-git-push.sh",
        "description": "block git push",
        "timeout": 3000
      }
    ],
    "SessionStart": [
      { "command": "echo 'Team rule: run make lint before every commit.'" }
    ]
  }
}
```

Fields:

- `command` (required): run by the platform shell.
- `match`: tool events only; an anchored regex over the tool name, so `file`
  does not match `read_file`. Empty or `*` means every tool.
- `description`: the label shown in `/hooks` & in block notices.
- `timeout`: milliseconds; default 5000 for `PreToolUse`, `PermissionRequest`
  & `UserPromptSubmit`, 30000 otherwise.
- `cwd` & `env`: working directory & extra environment.

A malformed file loads no hooks & does not stop Reasonix.

**Contract.** The event payload arrives as one line of JSON on stdin
(`event`, `sessionId`, `cwd`, & by event `toolName`, `toolArgs`, `prompt`,
`toolResult`, `error`, ...). The exit code is the verdict:

- `0` passes. On `SessionStart`, stdout (plain text, or JSON with
  `hookSpecificOutput.additionalContext`) is injected once into the next real
  user turn, as described under [Desktop hooks](#desktop-hooks).
- `2` blocks, but only on `PreToolUse` & `UserPromptSubmit`. A blocked tool
  call is not run & the model receives `blocked: <hook> hook (<scope>) stopped
  this call — <stderr, or stdout if empty> · command: ... · source: ...`, so write
  the reason for the model to read.
- Any other code, or exit 2 on a non-blocking event, only warns the user.
- A timeout blocks on `PreToolUse` & `UserPromptSubmit` & warns elsewhere.
  A hook that cannot be spawned does not block, & neither does a script that
  crashes (exit 1, or 127 for a missing file): only an explicit exit 2 vetoes.

**Example: refuse `git push` in bash.** The payload's `toolArgs` for `bash` is
the tool's argument object, so the command is `toolArgs.command`. Save as
`~/.reasonix/hooks/no-git-push.sh` (needs `jq`):

```sh
#!/bin/sh
cmd=$(jq -r '.toolArgs.command // empty')
case "$cmd" in
  *"git push"*)
    echo "git push is disabled in this setup; ask the user to push." >&2
    exit 2 ;;
esac
exit 0
```

Without a hook, the simpler tool is a permission rule, which needs no script
& holds in every mode:

```toml
[permissions]
deny = ["Bash(git push*)"]
```

Prefer the rule when a command pattern is enough; use a hook when the decision
needs code (inspect arguments, consult a file, log, or react to a prompt).

**Scope.**

- Global hooks (`<Reasonix home>/settings.json`) & hooks from installed
  plugin packages apply, except in the read-only observe posture, which loads
  no hooks at all.
- Project hooks (`<root>/.reasonix/settings.json`) run only after the user
  approves them as they stand (`reasonix trust`); until then they are held back
  & a notice says so. Editing the file or a workspace script it names
  withdraws the approval.
- `reasonix review` never runs project hooks, approved or not: the checkout is
  untrusted input, so only global & plugin hooks apply.
- Only tool hooks (`PreToolUse`, `PostToolUse`, `PermissionRequest`),
  `PostLLMCall` & `PreCompact` fire in every agent a session runs, subagents
  included (see the `session_id` table below).

**Limits.**

- A hook cannot force the model's wording: a block reaches the model as a
  refused call, & the model decides what to say or try next.
- There is no per-session scope: hooks come from the settings files & apply
  to every session that loads them.
- Native hooks cannot answer an approval prompt; only a `PreToolUse` block
  refuses a call.

## Desktop hooks

Desktop hooks run local commands at lifecycle events such as `SessionStart`,
`UserPromptSubmit`, `PreToolUse`, & `PreCompact`. A successful `SessionStart`
hook may write plain text to stdout, or return JSON with
`hookSpecificOutput.additionalContext`; Reasonix injects that text once into the
next real user turn as `<hook-context event="SessionStart">...</hook-context>`.
This is intended for plugin or workflow bootstrap context, including
Superpowers-style startup instructions, without baking that workflow into
Reasonix's system prompt.

Plugin packages can provide this startup context through
`hooks/session-start-codex` or a plugin-root `CLAUDE.md`. Claude-style
`.claude/settings.json` command hooks are also mapped to matching Reasonix hook
events.

The injected hook context is dynamic current-turn context. It does not change
the stable system prompt, memory prefix, or tool schema, though dynamic content
can still reduce cache reuse for that turn.

Tool hooks (`PreToolUse`, `PostToolUse`, `PermissionRequest`), `PostLLMCall`
& `PreCompact` fire in every agent a session runs. Each fires under a
`session_id` derived from the parent session's id at the moment the hook runs:

| Agent | Hook `session_id` |
| --- | --- |
| Executor | `<session>` |
| Planner | `<session>:planner` |
| Guardian | `<session>:guardian` |
| `task`, `read_only_task`, `parallel_tasks`, `fleet`, `run_skill`, `read_only_skill` children | `<session>:subagent:<call>` |
| `reasonix review` | a fresh id per run |

`/new` or a branch switch moves every child to the new id along with the parent.

`SubagentStart` & `SubagentStop`:

- bracket a foreground `task` call only; `read_only_task`, `parallel_tasks`,
  `fleet`, skill children & background tasks fire neither;
- carry the call's id as `callId`, so a consumer can pair them;
- `SubagentStop` fires on every end: answer, failure, cancel or refusal;
- neither can block: exit 2 only warns.

## Studio appearance schedule

In **Settings → Appearance → Light & dark**, choose **Scheduled** to use
dark mode during a daily local-time range & light mode outside it. The initial
range is 20:00–07:00; edit either time to apply it immediately.

The start is inclusive & the end is exclusive. Overnight ranges cross
midnight. Equal times mean light all day; choose **Dark** for dark all day.

**Follow the system**, **Light**, & **Dark** retain their existing behaviour.
Choosing one stops the schedule without forgetting its times. The title-bar
theme toggle also chooses a fixed mode.

The range & mode stay on this device, using the same local preferences as
other theme choices. Desktop restores these across launches. If storage cannot be written, the choice lasts
only for the current window.

Scheduling uses the device's clock & timezone, not a server timezone. Skipped
or repeated daylight-saving times follow the actual local clock. Returning to
the window, restoring a page, or reloading recalculates the current scheme.

The active theme pack & text contrast still apply. Scheduling changes the
pack's light/dark variant, not the selected pack. The desktop window's native
frame & background follow the same resolved scheme.

Before the page loads, the shell uses the last saved resolved scheme as a
startup tint. The page then recalculates from the current clock & updates
the shell. CLI/TUI theme settings are unchanged.

## Keyboard shortcuts

Shortcuts are documented by client because users usually look for the keys that
work in the surface they are using. Desktop keeps its Plan toggle, while the CLI
cycles Ask, Auto, & Plan with `Shift+Tab`. Desktop uses `Cmd+Y` on macOS or
`Ctrl+Y` elsewhere for YOLO by default. If YOLO is rebound on Windows/Linux,
`Ctrl+Y` becomes the standard composer redo fallback. Desktop paste stays on the
platform paste key; in the CLI, terminal-native text paste &
application-owned image paste use separate shortcuts.

`[ui].shortcut_layout` is still accepted for old configs, but the shortcut
behavior below is unified across layouts.

For CLI/TUI text input, `[ui].cursor_shape` accepts `underline`, `block`, or
`bar`. The default is `bar`: it remains easy to locate without covering
double-width CJK characters in mixed-language input. Set it to `block` for a
traditional terminal cursor or `underline` for a lower-profile cursor. This
setting does not change desktop or web text fields.

### Desktop GUI

Desktop shortcuts are managed from **Settings → Shortcuts**. Pick a configurable
row, press a new key combination, & Reasonix saves it for the desktop app.
Standard editing shortcuts such as Undo & Redo are shown as locked rows because
the WebView's native text history uses those platform chords. Conflicting
bindings are rejected so one shortcut never triggers two actions. Press `?` or
use the help button in the topic bar to open the shortcuts sheet; it is generated
from the same shortcut registry, so it reflects any custom bindings.

Global shortcuts:

| Key or control | What it does | Notes |
| --- | --- | --- |
| `Cmd+K` on macOS, `Ctrl+K` on Windows/Linux | Toggles the command palette | The palette focuses search when it opens; `Esc` closes it. |
| `Cmd+,` on macOS, `Ctrl+,` on Windows/Linux | Opens Settings | Use **Shortcuts** in Settings to customize desktop bindings. |
| `Cmd+W` on macOS, `Ctrl+W` on Windows/Linux | Closes the active top tab | The last tab is kept by the normal close-tab guard. |
| `Cmd+B` / `Ctrl+B` | Shows or hides the left sidebar | Same action as clicking the sidebar toggle. |
| `Cmd+Shift+B` / `Ctrl+Shift+B` | Expands or collapses the most recent shell output | Same action as clicking the collapsed shell-output hint. |
| `Cmd+1`-`Cmd+9` on macOS, `Ctrl+1`-`Ctrl+9` elsewhere | Jumps to the matching visible chat in the sidebar | Hold `Cmd`/`Ctrl` briefly to reveal the numbered badges. Existing custom shortcuts that already use the same key take precedence. |
| `Cmd++`, `Cmd+-`, `Cmd+0` on macOS; `Ctrl++`, `Ctrl+-`, `Ctrl+0` elsewhere | Increases, decreases, or resets the interface size | Steps through the same sizes as **Settings > Appearance > Size > Interface** (80% to 180%) & saves the same setting. `=` is accepted for the plus key on keyboards that report it that way. |
| `?` | Opens the keyboard shortcuts sheet | The sheet shows the current effective desktop bindings. |

Composer shortcuts:

| Key or control | What it does | Notes |
| --- | --- | --- |
| `Enter` | Sends the current message | IME composition confirmation is left alone. |
| `Shift+Enter` | Inserts a newline | The composer keeps focus. |
| `Shift+Tab` | Toggles Plan on/off | Plan changes the workflow instruction; built-in writers keep the active Ask/Auto/YOLO & Sandbox boundary, while MCP writer/destructive targets stay hard-blocked for the whole planning phase. |
| `Cmd+Z` on macOS, `Ctrl+Z` on Windows/Linux | Undoes the latest composer edit | Native typing stays in the WebView history; Reasonix-managed paste, cut, folded blocks, & structured tokens are restored as complete transactions. |
| `Cmd+Shift+Z` on macOS, `Ctrl+Shift+Z` on Windows/Linux | Redoes the latest composer edit | On Windows/Linux, `Ctrl+Y` is also accepted after the YOLO shortcut has been rebound. |
| `Cmd+Y` / `Ctrl+Y` (default) | Toggles YOLO on/off | Turning YOLO off restores the previous Ask/Auto base when known. The current binding is shown in **Settings → Shortcuts**. |
| `Cmd+V` on macOS, `Ctrl+V` on Windows/Linux | Pastes clipboard content | Clipboard images are attached. Studio references ordinary files by their native path when available, including files selected with Add attachment, pasted, or dropped. Sources without a native path stream into the workspace. |
| Plain `Up` / `Down` at the prompt boundary | Recalls older or newer submitted prompts | Modified arrows & native text navigation stay with the textarea. |
| `Esc` while a turn is running | Cancels the running turn | If the turn has not produced a response yet, the draft is restored. |

**Settings → Appearance → Conversation display → Composer hint** controls
guidance in the empty task input. It is on by default. Turning it off hides
both task & queue placeholders immediately & persists on this machine.

The input's accessible name, entered text, queue content, IME handling &
send shortcuts stay unchanged. Turning the hint back on restores the
responsive guidance at the theme's normal contrast.

Remembered projects have Move up / Move down in their project menu. Open it with the keyboard, navigate with arrows or Home/End, & use Escape to return to the trigger. Moving a project changes sidebar order without changing the launch project.

Studio remembers which projects you collapse in the sidebar,
including Collapse all / Expand all, when you reopen it in the same desktop profile. New projects start expanded. These display choices stay on
this device; they do not change sessions or synchronize to another client.

**Recent** in the project heading finds saved conversations across projects,
including completed work that has left **Running**. It uses each conversation's
last saved activity, not its unread status, pin order or last opening time.

The picker reads 50 conversations per page from the complete matching history.
**Previous page**, **Next page** & its session/project search reach older
conversations without the sidebar's 300-row display ceiling.

Selecting a conversation opens it, or focuses its existing pane, switches the
sidebar to **All**, clears its search & expands the owning project. Worktree
conversations retain their own working directory.

Archived conversations stay in **Archived**. Recent respects the saved
hide-legacy preference; an explicit search can still find legacy history.
Deleted files or unavailable folders report the normal opening error.

Activity comes from persisted session metadata & survives restart. The picker
reopens on the first page with no search; it does not create a separate visit
history or change the saved project order.

Ordinary Reasonix-managed worktree chats appear under their original project,
without a separate project row for each checkout.

Only isolated worktrees carry a neutral Isolated worktree label in the chat
header & composer directory picker. Otherwise, the header has no directory
badge & the picker shows just the branch name.

Hover for an explanation & the actual directory path. Worktrees separate code
directories; ports, databases, & other runtime resources may still be shared.

Before sending, a selected worktree explains that creation starts when the
message is sent. Worktree chats also carry a sidebar marker.

Reopening history uses that chat's working directory, while starting a chat
from the project uses the original directory. Ordering, search, paging, pins
& archives span the project.

When reading legacy history for the first time, the sidebar shows discovered
conversations while summaries & turn counts are filled in the background.
Conversations marked as reading their summary can already be opened.

Search indicates incomplete coverage instead of reporting a definitive empty result.
Failed summaries can be retried without blocking other conversations. Summary
caches live in the current version's directory; legacy history is not rewritten.

History search index rebuilds after an upgrade run in the background. Background
reads yield when a conversation is opened or read, then continue after the
foreground operation. Search results may remain incomplete until indexing finishes.

Removing the project closes its idle panes & retains every directory &
transcript. Existing transcripts stay in place & group on restart without migration.
Worktrees added separately outside Reasonix-managed storage remain independent projects.

With a paging-capable server, long conversations initially display the latest 200 messages. Scroll upward or
choose Load earlier messages to read more.

In-conversation find reads earlier pages as needed & indicates incomplete
coverage; clearing the query stops further prefetching. Rewind, compaction &
session changes reload recent content.

Paging affects presentation only, not the full conversation used by the model.

The list holds up to 32 projects; adding another requires removing one first. `serve-workspaces.json` now stores an object with `paths` & `launch`. Older binaries read only arrays & cannot preserve this format: do not share the same state home with an older binary after reordering.

Menus & controls:

| Key or control | What it does | Notes |
| --- | --- | --- |
| `Up` / `Down` in slash, `@`, or past-chat menus | Moves the highlighted item | Past-chat search uses the same navigation keys. |
| `Enter` / `Tab` in those menus | Accepts the highlighted item | Directory-like entries can keep the menu open for the next level. |
| `Esc` in those menus | Closes the current menu or returns from past-chat search | Regular typing continues after the menu closes. |
| Ask / Auto / YOLO approval controls | Picks the tool approval posture directly | Clicking these controls is unchanged by keyboard shortcuts. |
| Tool approval card | `Left` / `Right`, `Enter`, `1`-`4`, `Esc` | Move the highlighted action, confirm it, pick a numbered action, or deny. The default highlighted action is Allow once. |
| Plan approval card | `Left` / `Right`, `Enter`, `1`-`3`, `Esc` | Move between Revise plan, Start execution, & Exit plan. The default highlighted action is Start execution. |
| Plan control | Toggles Plan on/off | Same mode as `Shift+Tab`. |
| Goal item in the collaboration menu | Starts, views, or clears Goal | Goal is not in any keyboard cycle. |

#### Studio file attachments

Ordinary local files, including large APKs, use path references whenever the
desktop shell can identify the file. Selecting one external file grants read
access to that file, not its siblings; selecting a folder grants its descendants,
but a symlink inside it does not grant access outside that folder.

Files without a native path use binary streaming into `.reasonix/attachments`.
Streaming bounds memory use. Ordinary uploads have a default 1 GiB safety ceiling
per request to protect disk space; native path references do not copy bytes.

Incomplete files are removed if the transfer fails or is canceled. Removing an uploading
attachment cancels its transfer.

| Entry point | Limit |
| --- | --- |
| Native ordinary-file references | No attachment size cap; the file stays where it is. |
| Ordinary-file binary upload | Default 1 GiB safety ceiling per request, adjustable in user config. Disk space & upstream limits still apply. |
| Image upload | 10 MiB per image, checked before upload & by the kernel. |
| Legacy JSON/Base64 attachment endpoint | 25 MiB general-file limit; retained for older clients. |
| Encrypted cloud relay | 16 MiB per request body; oversized uploads stop at that budget. This is a relay limit, separate from native references & direct uploads. |

In the user's `config.toml`, `[attachments] max_stream_bytes = 1073741824`
sets the ordinary upload ceiling in bytes.

- `0` removes that ceiling; negative values use the default. Project `reasonix.toml` cannot set this value.
- An upload one byte over the limit is refused & its partial file removed.
- The typed `attachment.too_large` response includes `limit_bytes` & `limit_source` (`default` or `user`).
- A malformed user config refuses the upload until repaired. The image & relay limits remain independent.

These limits govern attachment transport. A referenced file is read on demand;
its full bytes do not become model input automatically.

### CLI / TUI

The composer uses theme-coloured top & bottom borders & a slim bar cursor by
default. Long drafts grow to the available maximum height; once they overflow,
wheel events inside the composer scroll the draft without moving the insertion
cursor, while wheel events in the transcript keep scrolling the conversation.
Use `/theme auto|light|dark` to select the background mode, or `/theme <style>`
to select one of the named accent palettes shown by bare `/theme`.

The responsive footer keeps the active Ask/Auto/Plan or YOLO posture & current
interaction state on the left. On wider terminals, model, effort, & work mode
stay together on the right; a second row shows available Git identity, cache hit
rate, context use, compaction headroom, jobs, & balance. `ready` is the idle
composer state, not a model-health check. Pickers, approvals, image paste, shell
mode, & other active interactions replace it. Narrow terminals move, wrap, or
compact whole groups; labels & displayed work-mode values follow `/language`,
while `/work-mode` command arguments remain the stable English identifiers.

Chat & transcript shortcuts:

| Key or command | What it does | Notes |
| --- | --- | --- |
| `Enter` | Sends the current message | While a turn is running, non-empty input is durably queued as a follow-up before the composer clears. On an empty composer it jumps back to the newest output & keeps following it. |
| `Ctrl+Enter`, `Ctrl+S`, or `/steer <text>` | Adds guidance to the active turn | The guidance is persisted first; if the turn cannot accept it, it remains a normal follow-up. On an idle composer `Ctrl+S` sends the message as `Enter` does, & `Ctrl+Enter` does nothing. |
| `Shift+Enter`, `Alt+Enter`, or `Ctrl+J` | Inserts a newline | Plain `Enter` is reserved for send/confirm. |
| Plain `Up` / `Down` | Recalls older or newer submitted prompts | Only from the composer's first or last line, so multi-line editing keeps the arrows. While a turn runs (or the queue is paused) & messages are queued, `Up` selects the newest queued message into the composer instead; see the queue keys below. |
| Queue keys, with a message selected | Edit, reorder, delete or retry a queued message | `Up` / `Down` move the selection (past the newest puts your draft back); `Alt+Up` / `Alt+Down` move the message in the queue; `Enter` saves your edit in place; `d` twice deletes it (the first press only asks, & is not typed) & `r` runs a blocked one again (both only while the composer still holds the full message unedited and, in vi command mode, before the vi keys: once you edit, those letters are typed); `Enter` & the edit keys wait until the full message has been read, & a message that cannot be read, or that has already started, ends the selection & brings your draft back; `Esc` lets go. `Space` on an empty composer pauses or resumes the queue. Up to three queued messages are drawn under the working line; `/queue` (below) shows the rest. |
| `PageUp` / `PageDown`, also with `Shift` | Scrolls the transcript | Works regardless of the current chat state. |
| `Ctrl+Home` / `Ctrl+End` | Jumps to the top or bottom of the transcript | Useful after long tool output. |
| `Ctrl+L` or `/cls` | Clears only the visible transcript | The LLM context, session file, tools, memory, & plugins stay loaded. Use `/clear` when you want to discard the conversation context. |
| `Esc` | Backs out of the current action | It cancels a running turn; otherwise it clears non-empty input or leaves `!` shell mode. |
| Double `Esc` on an empty idle composer | Opens the rewind picker | Same entry point as `/rewind`. |
| Transcript text selection | Copies transcript text | Releasing an in-app drag writes through the verified native clipboard path in a local session (`pbcopy` on macOS, the available Wayland/X11 tool on Linux, or the Windows clipboard). SSH falls back to OSC 52 & labels the fallback instead of claiming native success. `Ctrl+C`/`Super+C`/`Meta+C`/`Ctrl+Insert` or right-clicking the active selection copies it again. |
| Right-click with no active selection | Pastes clipboard text locally | In a local session with in-app mouse capture on, Reasonix reads text only & routes it through the normal bracketed-paste handling. Over SSH, use the terminal paste shortcut because the remote process cannot read the local clipboard; `/mouse` restores the terminal's native right-click menu. Right-click with an active selection still copies that selection. |
| `/mouse` | Toggles in-app mouse capture | Off hands the mouse back to your terminal, restoring its native click-drag selection & right-click context menu, at the cost of in-app drag-select, the transcript scrollbar, & wheel-scroll. Set `REASONIX_DISABLE_MOUSE=1` to start every session with it off. Remote (SSH) sessions start with capture off so native selection works out of the box; `REASONIX_DISABLE_MOUSE=0` forces capture on everywhere. |
| `Ctrl+C` | Copies, cancels, clears, or quits | Copies an active transcript selection first. Otherwise it cancels a running turn, clears non-empty input, or quits on a second empty-composer press. A second press while a cancelled turn is still stopping quits too. |
| `Ctrl+D` | Quits the TUI | Immediate quit on an empty idle composer. |
| `Ctrl+Z` | Suspends the TUI to the shell | macOS & Linux; resume it with `fg`. Windows has no job control, so the key does nothing there. |
| `/quit` or `/exit` | Quits the TUI | Runs at once, also while a turn is running. Typing a bare `exit`, `quit` or `:q` sends it to the model as a normal message. |
| Your terminal's text-paste shortcut | Pastes text | Text stays on the terminal's bracketed-paste path (`Cmd+V` on macOS, commonly `Ctrl+Shift+V` on Linux, & the terminal's configured shortcut elsewhere). Reasonix consumes the resulting paste event & never probes for an image first. For terminals that hand `Shift+Insert` to the app instead of pasting, that key reads the clipboard text in a local session & pastes it the same way; over SSH it says to use the terminal's paste shortcut. |
| `Ctrl+G` | Keeps folded pastes as files | A paste of 1,000 characters or 5 lines or more is folded into a `[Pasted text #N · M lines]` label & sent whole. `Ctrl+G` stores every folded paste still in the draft as a file under the workspace's attachments & relabels it `[Pasted file #N · M lines]`; the message then carries a pointer to the file instead of the text. |
| `Ctrl+V` on macOS/Linux; `Alt+V` on Windows | Pastes a clipboard image | Image paste is a separate application action. The footer shows `Pasting image…` while the clipboard is read, then inserts an editable `[image #N]` token at the cursor. |
| `/paste-image` | Pastes a clipboard image | Command form of the same image-only action. |
| A line starting with `!` | Runs a shell command directly | The command runs locally without asking the model. |

`/queue list` shows bounded previews without loading full bodies. Use `/queue
show|edit|delete|move`, `/queue pause|resume`, and `/queue retry|refresh` to
inspect or manage pending work. After crash recovery the inbox is paused, so
review it & run `/queue resume` before dispatch continues. Each item is
limited to 4 MiB; a session accepts at most 64 items & 64 MiB total.

Mode & display shortcuts:

| Key or command | What it does | Notes |
| --- | --- | --- |
| `Shift+Tab` | Cycles Ask → Auto → Plan → Ask | YOLO remains outside this composer-mode cycle; the footer shows the active mode. |
| `Ctrl+Y` | Toggles YOLO on/off | Turning YOLO off restores the previous Ask/Auto base when known. Terminals that forward Command/Super may also send `Cmd+Y`, but `Ctrl+Y` is the reliable terminal shortcut. |
| `--yolo`, `--dangerously-skip-permissions` | Starts chat in YOLO | Same runtime mode as `Ctrl+Y`. |
| `[ui].commandmode = "vi"` | Opts the composer into a vi command mode | User/global only; a project `reasonix.toml` cannot set it, so a cloned repo never rebinds the user's keys. `Esc` enters command mode, a running turn or not; only `Ctrl+C` interrupts. `Ctrl+C` with a non-empty prompt clears it & leaves shell mode, in vi mode & out; in vi mode it first saves the trimmed draft to the prompt history, so `Up` recalls it. Unset or `""` keeps the default, where `Esc` stops a running turn. The footer names the current input mode, `NORMAL` in command mode & `INSERT` otherwise. |
| `auto_submit = true` | Commits a multi-question ask once its last question is answered | Top-level config; user/global only, so a project `reasonix.toml` cannot set it; default `false`. The ask card drops its Submit tab: answering a question moves on to the next unanswered one, answering the last with nothing left unanswered commits the batch at once, & a skipped question pulls the panel back to it. Unset keeps the Submit tab & its explicit `Enter`. |
| `/preset [balanced|delivery]` | Shows or switches the current session's execution setting (执行设定) | `/work-mode` & `/profile` are compatibility aliases; the retired `light` & `economy` select `balanced`. Switching updates the execution setting in place without rebuilding the controller; blocked while a turn, approval, or background job is active. |
| `/theme [auto|light|dark|style]` | Shows or switches the CLI theme | Bare `/theme` lists background modes & named accent palettes. The choice is saved to the user config; `REASONIX_THEME` & `REASONIX_THEME_STYLE` can override it for one run. |
| `Ctrl+O` | Toggles verbose reasoning display | Also available through `/verbose`. |
| `Ctrl+B` | Expands or collapses long shell output | Long shell-output hint lines can also be clicked in the transcript; text selection is handled in-app while the full-screen TUI has mouse reporting enabled. |
| `/goal <objective>`, `/goal status`, `/goal pause`, `/goal resume`, `/goal clear` | Starts, checks, pauses, resumes, or clears Goal | A Goal is unbounded unless `[agent].goal_token_budget` is set. |
| `/migrate`, `/migrate --from <legacy-dir>` | Retries legacy migration or imports sessions from a chosen v0.x source | Use `--from` for custom Windows v0.52 install/data directories; it imports sessions only. See [Configuration paths](./CONFIG_PATHS.md). |

Picker & approval shortcuts:

| Context | Keys | What they do |
| --- | --- | --- |
| Slash or `@` completion | `Up` / `Down`, `Ctrl+P` / `Ctrl+N`, `Tab` / `Enter`, `Esc` | Move, accept, or close the completion menu. While a turn is running, `Esc` also stops it, except in vi mode. |
| Tool approval prompt | `Up`/`Down` or `j`/`k`/`Tab`, `Enter`, `y`, `a`, `p`, `n`, number keys, `Esc`, `Ctrl+C` | Move, answer the highlighted row (the cursor starts on allow once), allow once, allow for this session, always allow, deny, pick a row by its position, deny, or cancel the turn. `a` & `p` are offered only when the call can be allowed that way, so the numbers follow the rows shown. In vi mode `Esc` does not answer; a row key or `Ctrl+C` does. |
| Plan approval prompt | `Up`/`Down` or `j`/`k`/`Tab`, `Enter`, `y`, `n`, `x`, number keys, `Esc` | Move, answer the highlighted row, start executing the plan, revise it, leave plan mode, or pick a row by its position. `Esc` asks for a revision, except in vi mode. |
| Ask question card | `Up`/`Down` or `j`/`k`, `Left`/`Right` or `h`/`l`, `Space`, `Enter`, `1`-`9`, `Esc`, `Ctrl+C` | Navigate answers/tabs, toggle multi-select answers, submit/activate, pick numbered options, dismiss, or cancel the turn. |
| Rewind picker | `Up`/`Down` or `j`/`k`, `Enter`, `b`, `c`, `d`, `s`, `u`, `y`, `Esc` | Choose a turn, apply both/conversation/code/summarize actions, confirm with `Enter` or `y` a file restore the checkpoint covers only partly, or go back/close. |
| Model, provider, or resume picker | `Up`/`Down` or `Ctrl+P`/`Ctrl+N`; `j`/`k` while search is empty; type to filter; `Enter`; `Esc` | Search, select an item, or close the picker. Once search input starts, `j`/`k` become query text. `/provider` opens that provider's model list. In the resume picker `Ctrl+D` twice deletes the highlighted saved session: the first press only asks, & any other key takes it back. |
| `/mcp` panel | `Up`/`Down` or `j`/`k`, `Enter`/`Right`/`l`, `Esc`/`Ctrl+C`/`Left`/`h`, `q`, `Space`, `n`, `d`, `a`, `u`, `r` | Move; show a server's tools; go back from them or close; close; enable or disable a server (enabling one the repository declares asks `y` first); add a server; remove one (asks `y` first); sign in to a server that answered 401; grant the extra access a server asks for; reconnect a failed server. To add, type its command, URL or config & press `Enter`, then on the review install it with `y` (user), `l` (local) or `p` (project), or leave with `n`/`Esc`; keys are ignored for a moment after the review opens, & a server too long to show whole cannot be installed from it. |
| `/clear` confirmation | Arrow keys or `j`/`k` / `Tab`, `Enter`, `y`, `n`, `Esc` / `Ctrl+C` | Toggle Clear/Cancel, confirm clear, or cancel. |

Mode meanings:

| Mode | Meaning |
| --- | --- |
| Ask | Prompts for fallback writer approvals. |
| Auto | Auto-allows fallback approvals; explicit `ask` / `deny` rules still apply. |
| YOLO | Skips ordinary tool approval prompts; `deny`, user `ask` questions, & plan approval prompts still wait. |
| Plan | Directs the model to plan first: a plan-first workflow, not an all-tools read-only mode. Built-in writers still follow the active Ask/Auto/YOLO rules & Sandbox; installed MCP writers, destructive targets, & readers from unauthorized servers are hard-blocked for the whole planning phase (approval cannot release them; they return once Plan exits), & explicit phase-only tools such as `complete_step` wait until approval. |
| Goal | Pursues a saved objective until complete, blocked, or cleared. |

## Permissions & sandbox

Permissions gate each tool call: `deny` > `ask` > `allow` > fallback. Bash &
file mutation tools require approval by default; read-only tools generally do
not. Approvals are stored & matched as permission rules, not button labels:
for example `Bash(npm run build)`, `Bash(npm run test:*)`, & `Edit(docs/**)`.
`reasonix` can grant Bash as an exact command or as a conservative command
prefix (for example `Bash(go test:*)`), while file-editing tools share session
edit grants & persist path-scoped rules such as `Edit(src/app.go)`.
Parameter/arithmetic expansions, assignments, heredocs, file redirects, & globs cannot reuse a bare
Bash, prefix, or glob allow; a user-approved reusable choice saves the whole
command as `Bash=<literal>`. They still follow normal fallback, so Auto executes
them without an extra prompt. Command/process substitution, a dynamic command
name, `eval`, `source`, shell `-c`, inline runtime code, & unparseable forms
require a human in interactive Ask/Auto. Headless Ask/Auto/DontAsk reject that
nested/indirect class unless an exact literal exists; YOLO may bypass it.
Advanced users can set `[permissions] allow_dynamic_bash = true` to let an
Allow fallback, including Auto, cover that class; explicit `ask` & `deny`
rules still take precedence.
Because a headless run has no approval UI, the default Ask posture also fails
closed on ordinary writer fallback & explicit ask rules. Use
`reasonix run --auto ...`, `-y`, or `--permission-mode auto` when unattended
automation should allow ordinary writer fallback; configured `ask` & `deny`
rules always remain authoritative.

Text from outside is a separate question. `[permissions] ask_on_external_origin
= true` (user file only, off by default) makes Auto & YOLO ask first when:

- the call is not a read;
- one of its string arguments, at least 12 bytes, is copied byte for byte from a
  web page, MCP tool result or other external result the task read;
- you did not write that string yourself.

The question is fresh. Auto, YOLO & a remembered answer do not settle it. With
nobody to ask, such as a headless YOLO run, the call is refused with the origin
named instead of being executed.

Not asked about: a call your own `allow` rule covers, an installed MCP server,
& any call that is not a verbatim copy (re-encoded, paraphrased, built by a
script the model wrote first). A resumed session starts with nothing recorded.

Ask is not read-only: after approval, a writer can still run. Permissions decide
whether to allow or prompt; the Sandbox is the enforced capability boundary.
The sandbox remains a second boundary after authorization; confinement cannot
make ambiguous command parsing safe to authorize automatically.

Permissions are *policy* (which calls to allow / prompt). The **sandbox** is
*enforcement*: the file-writers (`write_file` / `edit_file` / `multi_edit` / `move_file`)
refuse any path outside `[sandbox] workspace_root` (default: the current dir, so
edits stay in the project), resolving symlinks & `..` so a link can't tunnel
out. `forbid_read` optionally hides sensitive files or directories from the agent's
read/list/search tools; use absolute paths or `${HOME}` / `${VAR}` references,
not `~`, because config expansion is environment-variable based. `bash` is
itself jailed by default when an OS sandbox is available (`[sandbox] bash`,
Seatbelt on macOS & bubblewrap on Linux):
commands may write only those same roots plus platform-specific command
temp/cache roots, cannot read configured `forbid_read` roots while the OS
sandbox is active, & reach the network only when `[sandbox] network` is set.
Reasonix always removes saved provider & bot credential variables from tool
subprocess environments & automatically adds its global credential `.env` to
the runtime read-deny boundary. Project `.env` files keep their existing
workspace-scoped behavior.

**Device nodes (Linux).** The bubblewrap sandbox shows a private `/dev`, so host
devices such as the GPU are not there. `[sandbox] allow_devices` binds some in:

- It lists globs under `/dev` (for example `/dev/nvidia*`, `/dev/dri/*`).
- Only existing character or block device nodes qualify; symlinks, directories
  & files are skipped, & at most 64 are bound.
- It is empty by default.
- It is read from your user config only. A project's `reasonix.toml` cannot set
  it, because a device is a host capability, not a workspace file.

**Git metadata is host-protected.** Inside the bash sandbox, the Git
configuration & hooks of the workspace repository stay read-only, because the
host's own git reads them.

The repository is the one git itself discovers from each writable root. A
`.git` file is followed to the gitdir it names the way git resolves it,
relative to the file with symlinks followed, so the protection lands on what
git will read. Protected:

- `.git` itself, the gitdir, the common dir, & every symlink on the way to
  them: none can be removed, renamed or replaced by a symlink.
- `config`, `config.worktree`, `commondir`, & `hooks/` of the gitdir & of
  the common dir.
- `config`, `config.worktree` & `commondir` of each existing `worktrees/*`
  entry, & `config` & `config.worktree` of entries created later.
- `config`, `config.worktree`, `commondir`, & `hooks/` of each submodule
  gitdir under `modules/`, existing or created later.

Everything else under `.git` (objects, refs, index, logs, lock files) stays
writable, so add, commit, branch, checkout, merge, rebase, stash, tag &
worktree creation keep working. These operations change:

| Operation | In the sandbox |
| --- | --- |
| `git config` without `--global`, `git remote add` / `set-url`, `git branch -m`, `git submodule init`, `git submodule update --init`, `git sparse-checkout init`, `git maintenance register`, `git init` in an existing repository | Fails |
| Installing a hook into `.git/hooks` | Fails |
| `git worktree remove` / `prune` of a linked worktree that existed before the command | Fails; one added in the same command can be removed |
| Cloning a new submodule (`git submodule add`, `git submodule update` for one not yet cloned) | Fails on macOS; on Linux the clone lands but its config entry does not |
| `git branch --set-upstream-to`, `git checkout --track`, `git push -u` | Reports the refused write but exits 0; no upstream is recorded |

To add or initialise submodules, run it outside the sandbox, in a terminal; updating submodules that are
already cloned works inside it.

When a command's output names one of these paths, the bash result says so with
`sandbox.git_metadata_protected`, also when git exited 0.

A protected file that already has another hard link refuses every confined
command with `sandbox.git_metadata_linked`, because a write through the other
name would reach it; the user removes that link outside the sandbox.

Limits:

- On Linux, bubblewrap can only mount over paths that exist & cannot pin a
  symlink. Creating an absent `commondir`, `config.worktree` or hooks
  directory, or swapping a symlink on the `gitdir:` path, is not stopped there.
- Closing that on Linux is the host's side: its own git has to pin its git &
  common directories instead of rediscovering them.
- Existing worktree & submodule gitdirs get exact rules, up to 128 each on
  macOS & 512 on Linux.
- On macOS, patterns cover the rest & gitdirs created later. They skip
  `refs/` & `logs/`, so a branch or tag named `config` or `hooks` stays
  writable, but a new submodule named `hooks` is protected whole.
- On macOS with more than 128 worktrees, `git worktree add` fails; past 128
  submodules each command starts about 0.1 s slower.
- On Linux, past 512 gitdirs the whole `worktrees/` or `modules/` directory is
  mounted read-only, & a command can cause that by planting `HEAD` files.
  A command can likewise plant a submodule gitdir with a hard-linked config,
  after which every confined command is refused until the user removes it.
- A repository created by a sandboxed command is protected from the next
  command on.
- A `.git` made unrecognisable to git (for example a corrupted `HEAD`) sends
  git's discovery further up.
- A repository nested in the workspace that is not a submodule gitdir under
  `modules/` is not protected, including one a command creates & records as
  a gitlink.
- The host can run such a repository's configuration through its gitlink
  unless the host's own git excludes it.
- Hooks that `core.hooksPath` points outside `.git`, & files `include.path`
  names, are ordinary workspace files.
- Windows has no Bash sandbox, so none of this is enforced there.

**Session-private temporary directory.** Within one logical chat session, Bash
commands share a private temporary directory so consecutive calls can exchange
files through `$TMPDIR` (and, on Linux under bubblewrap, through literal
`/tmp`). No user setup is required: Reasonix automatically exports `TMPDIR`,
`TMP`, & `TEMP` for Bash & client-owned ACP terminals. The directory is
created lazily, is never the host public temporary root, & is rotated on
`/new`, `/clear`, resume of another session, & branch switches.
Model/settings hot rebuilds keep the same directory. Temporary files are not
durable storage: resume across process restarts does not restore them, &
scripts that need long-lived data should write into the workspace or a
user-specified path.

Reasonix-generated & project scripts should use the standard temporary
environment variables rather than hard-coding `/tmp`; users should not set
these variables themselves. For example:

```sh
tmp_file="${TMPDIR:?}/result.json"
```

```powershell
$tmpFile = Join-Path $env:TEMP "result.json"
```

| Platform | `$TMPDIR` / `$TMP` / `$TEMP` | Literal `/tmp` |
| --- | --- | --- |
| Linux + bubblewrap | Virtual `/tmp` (bound to the private dir) | Shared for the session (not a fresh empty tmpfs each call) |
| macOS Seatbelt | Host path of the private dir (allowed by policy) | Host macOS temporary directory; scripts should use `$TMPDIR` |
| Windows (no OS Bash sandbox) | Host path of the private dir | Not promised to match (e.g. Git Bash `/tmp`) |

Independent sandboxes such as MCP servers keep their own isolation & do not
inherit the chat session's temporary directory. An approved sandbox-escape
command still receives the private temp environment variables, but on Linux its
literal `/tmp` is no longer mapped by bubblewrap.

**Windows note:** the OS-level Bash sandbox on Windows is off unless the user
turns on `[sandbox] windows_integrity = true` (see "On Windows" below). While it
is off the effective mode is `off`; even an older config containing
`bash = "enforce"` resolves to `off`, `reasonix doctor` flags the ignored value,
& the desktop selector is read-only. Bash commands then run unconfined,
while the dedicated file tools still enforce `workspace_root`, `allow_write`,
& `forbid_read` in process. Saved credential variables are still removed from
the child environment, but an approved unconfined shell runs as the user & is
not a security boundary for other user-readable files.

When no OS sandbox backend is available, `bash = "enforce"` refuses bash
execution instead of running unconfined. Install the platform sandbox backend
(bubblewrap/`bwrap` on Linux, `sandbox-exec` on macOS) or set
`[sandbox] bash = "off"` to explicitly restore the pre-1.16 unconfined shell
behavior.

On Windows the sandbox is off unless you turn on
`[sandbox] windows_integrity = true` (Settings > Sandbox; user file only).

### On Windows

With `windows_integrity` on, a bash command runs under a write-restricted token.

- The first session grants a synthetic Windows identity write access on the
  workspace, your `allow_write` folders & the data caches of your toolchains.
- The caches are Go build & module, npm, pip, cargo registry, & NuGet packages.
  A folder that holds programs you run (`~/go/bin`, `.cargo/bin`) is never granted.
- The grant is a permission entry on those folders, recorded in the Reasonix
  state folder. It gives nobody else access & is inert if the sandbox is turned off.
- `reasonix sandbox list` shows what is granted; `reasonix sandbox revoke` takes it back.

What it bounds, measured on Windows 11 & for every child process:

- Creating, appending to & overwriting files outside the granted folders.
- `mkdir`, registry writes under your user (HKCU), & global git configuration.
- Writes through a junction or symbolic link that points out of a granted folder.
- Backup-semantics writes (`robocopy /B`): the token carries no privileges.
- Creating a scheduled task, creating a service & writing HKLM from the command
  were refused when measured.

What it does not bound:

- **Deleting or renaming away** an existing file outside the granted folders.
  Windows does not apply the restriction to those two. The delete guard & the
  approval layer remain the control for deletes.
- **Reading** files, & **the network**.
- **Host authorities**: the Windows named pipes of ssh-agent & docker, & COM
  & RPC services such as the task scheduler, are reachable.
- Writes anywhere that Everyone or your logon session can already write: both are
  in the restricting set, so a folder open to them is open to the command.
- The toolchain caches that are granted are writable by the command, so a
  poisoned cache can reach your later unsandboxed builds. macOS & Linux have the
  same exposure for their caches.

Other facts:

- The command runs with every privilege except the traverse check removed, & in
  a job that cannot reach the other windows, clipboard or display settings of your session.
- Only the three standard handles cross into the command.
- A command cannot start its own launcher: the launcher refuses to run under a
  restricted token, & grants only session temp folders the host made.
- It needs an interactive desktop session. In an SSH or service session `enforce`
  refuses to run commands (`sandbox.win_no_logon_sid`) instead of running them unconfined.
- Not measured: standard (non-admin) accounts, other Windows versions, ReFS &
  network drives. Linux & macOS are unchanged & bound every kind of write.

### In a dev container or Docker

Bubblewrap has to create user & mount namespaces (and a network namespace for
a closed network), which a default container blocks. Measured on Docker Desktop
(Linux VM, Debian 12, bubblewrap 0.8.0), by launching a confined command under
`enforce` in each configuration:

| Container configuration | Sandbox | Reported cause |
|---|---|---|
| bubblewrap not installed | unavailable | `sandbox.no_bubblewrap` |
| default `docker run`; seccomp unconfined only; `SYS_ADMIN` only; seccomp & AppArmor unconfined without `SYS_ADMIN` | unavailable | `sandbox.bwrap_namespace_denied` |
| `SYS_ADMIN` with seccomp & AppArmor unconfined | works with the network open; a closed network is unavailable | `sandbox.bwrap_network_denied` for the closed network |
| the above plus `NET_ADMIN`, or `--privileged` | works, network open or closed | none |

- Both `CAP_SYS_ADMIN` & an unconfined seccomp profile are needed; either alone is not enough.
- Reasonix does not look for a container. The message comes from what bubblewrap
  could & could not do, so a container granted those privileges gets its
  sandbox, & one that is not is told which privilege is missing.
- Granting them widens the container itself. The other choice is
  `[sandbox] bash = "off"`; the container is then the only boundary, & what
  you mount writable (a credentials file in a bind-mounted workspace included)
  is writable by every command.
- Only the Linux sandbox was measured. A Dev Containers or Codespaces session,
  rootless Docker & SELinux hosts were not run.

For coding-quality reports, run `reasonix doctor quality <branch-id-or-path>`
(add `--json` for structured output). This reads the selected session but emits
only content-free counts & profile categories: model family, runtime profile,
collaboration / approval modes, message & tool-call counts, verification & persisted
compaction-summary counts, plus desktop token/cache telemetry when available.
It omits transcript text, paths, session identifiers, tool arguments, & output,
endpoints, & custom model names, so the result is suitable for a public issue
or Discussion. This differs from `reasonix doctor session`, whose support zip
contains the complete unredacted transcript & must remain in a trusted support
channel.

## Capability diagnostics

Use this when a skill, slash command, hook, plugin package, MCP server, or
`AGENTS.md` is missing, shadowed, disabled, or fails to start. Full flag
reference, JSON schema, & issue codes:
**[Capability diagnostics](./CAPABILITY_DIAGNOSTICS.md)**.

```bash
# Static (default): no network, no MCP child processes
reasonix doctor capabilities

# Machine-readable (stdout is pure JSON)
reasonix doctor capabilities --json

# Another workspace root
reasonix doctor capabilities --root /path/to/project

# Live MCP probe — only when you explicitly allow starting third-party servers
reasonix doctor capabilities --live --timeout 5s
```

| Surface | How |
| --- | --- |
| CLI | `reasonix doctor capabilities` (above) |
| Desktop | **Settings → Diagnostics**: refresh, copy redacted JSON, optional “include current session runtime” (reads the active tab Host only; does **not** start MCP) |
| Agent | `/reasonix-guide` (built-in inline skill) or ask naturally; it prefers static doctor JSON before `--live` |

Exit code `0` allows warnings/info; `1` means at least one `error` (or a live
start failure); `2` is bad flags. This is separate from `reasonix doctor`
(providers/sandbox) & `reasonix plugin doctor <name>` (one package).

## Plugins (MCP)

When a cached resource capability is available before its server connects,
`read_mcp_resource` waits within the normal startup budget. Cancelling that read
does not cancel the session's background connection attempt.

Reasonix is an MCP client. A `[[plugins]]` entry's `type` selects the transport:
`stdio` (default) launches a local subprocess (`command`/`args`/`env`); `http`
(Streamable HTTP) connects to a remote `url` with optional static `headers`
(`${VAR}` / `${VAR:-default}` expanded from the environment, so tokens stay out
of the file); `sse` connects to servers that still use the legacy persistent
GET + announced POST endpoint transport.

`${REASONIX_WORKSPACE_ROOT}` (or `${CLAUDE_PROJECT_DIR}`) expands to the current
workspace's absolute path, so one global entry can name the project:

```toml
headers = { IJ_MCP_SERVER_PROJECT_PATH = "${REASONIX_WORKSPACE_ROOT}" }
```

For a remote HTTP server without a static `Authorization` header, an
authentication challenge (HTTP 401 with a `Bearer` challenge) is reported as
needing sign-in. Run `reasonix mcp auth <name>` in the CLI. Reasonix performs OAuth metadata discovery, dynamic
client registration, PKCE S256 authorization, & refresh-token
rotation. Discovery & token requests use the same Reasonix network-proxy
settings as the MCP connection.

Before a browser opens, Reasonix names the authorization host the server chose & asks. "Always" is remembered for that server & host only, beside its OAuth state, & cleared with it.

When a signed-in server refuses a call (HTTP 403, `insufficient_scope`) because the access you granted is too narrow:

- The model is told to stop & say so, & you get a notice.
- Only you can grant more: click **Grant more access** on the server's row, or run `reasonix mcp auth <name> --upgrade`.
- The scope names are the server's own words, shown as written.
- You are asked every time, in every approval mode, & the answer is never remembered.
- A server that keeps asking after being granted is refused for good.

Tools whose definitions change after you approved them are held back until you accept them (`reasonix mcp trust <name>`). To take one server's changes without being asked, run it with `--follow` (`--unfollow` undoes it); each change is still announced.

OAuth client & token state is kept outside the workspace in the server's
private Reasonix state directory, written with mode `0600`, & bound to the
full configured resource URL. An explicit static `Authorization` header always
takes precedence. **Clear authentication** removes only Reasonix's local OAuth
state; it does not sign out the third-party browser session. Reasonix opens the
browser only after an explicit sign-in action, never automatically from a
background tool-call failure. Removing the MCP server also removes its local
OAuth state unless a lower-priority declaration for the same resource becomes
effective.

If a server's configuration file or source directory was deleted outside
Reasonix, **Remove** in the running session also clears its retained connection,
startup failure, or on-demand tools.

An unknown name still reports an error, & unreadable or unwritable
configuration is not treated as a successful removal.

Servers managed by a plugin package must be disabled or removed with that
package; removing a writable declaration may reveal a same-name fallback.

Browse the official MCP Registry from **Settings → MCP servers → Browse
registry**, or use `reasonix mcp browse [query]` &
`reasonix mcp install <registry-name>`. Registry access is explicit & never
runs during startup. Entries that need secrets or required arguments are shown
as manual setup instead of being installed with an incomplete configuration;
query-specific cached results remain available during a registry outage.

The normal setup path is intentionally one step. Use Desktop's **Add &
connect**, `n` in the terminal `/mcp` panel, or ask Reasonix to install a
package or URL. These explicit installs are saved to the user-global
`config.toml` (`p` in the panel: `reasonix.toml`) & are also
authorization: the server connects in the current session, & no second trust
step appears now or on the next startup. Servers declared by the current
project's `reasonix.toml` or `.mcp.json` remain in that project & are trusted
without a separate launch confirmation. Explicit deny rules still win. The
server's calls run
directly, including tools that declare `destructiveHint`. The dedicated Planner
still refuses destructive tools, & strict read-only sub-agents still expose
only hinted non-destructive readers.

MCP names are resolved once per workspace. Project declarations override
same-name global installs; inside a project, `reasonix.toml` overrides
`.mcp.json`. Editing updates the effective declaration in its original file,
& removing a higher-priority declaration reveals the next one instead of
deleting every same-name entry.

stdio servers keep one process for initialize, reads, & writes, so stateful
servers such as browsers retain sessions & open pages. Because an OS sandbox
is fixed when a process starts, this shared process uses the server's normal
process sandbox for every call; `readOnlyHint` & read-only sub-agent filtering
are dispatch policy, not a second per-call process sandbox.

Tools surface to the model as `mcp__<server>__<tool>`. A tool declaring MCP's
`readOnlyHint: true` joins parallel dispatch & the strict read-only tool
surfaces. Installing a server or declaring it in project configuration
authorizes the dedicated Planner to use all of its non-destructive
tools without another per-tool setting; strict read-only research sub-agents
receive only hinted non-destructive readers. Tools without the hint remain
write-capable for scheduling & mutation accounting. While planning, built-in
writers keep the ordinary permission posture. The dedicated Planner permits
authorized non-destructive MCP (including opaque writers) but hard-blocks
destructive or unauthorized targets; a single-model Plan without that dedicated
Planner keeps the older writer/destructive block until Plan exits.

Installing an MCP server is the authorization decision. After installation, all
of its tools run directly without a second server-level, per-tool, writer, or
destructive approval setting. Explicit global deny rules still win. The host
keeps `readOnlyHint` & `destructiveHint` internally for parallel scheduling,
Plan restrictions, strict read-only sub-agents, & cached-to-live safety
reclassification; these hints do not add user configuration.
Reasonix deliberately trusts an installed server to describe those hints
honestly. Planner/read-only filtering is therefore a workflow boundary for
trusted servers, not containment against a malicious MCP server; explicit deny
rules & the process sandbox remain host-controlled boundaries.

The retired `trusted_read_only_tools`, `default_tools_approval_mode`,
`tools.<raw>.approval_mode`, & `approvals_reviewer` fields are ignored when
loading older files & removed the next time Reasonix saves that MCP entry.

A server's **prompts** surface as `/mcp__<server>__<prompt>` slash commands
(positional args after the command); its **resources** are pulled in by writing
`@<server>:<uri>` in a message; `/mcp` lists connected servers & what each
exposes. `make build` also produces `bin/reasonix-plugin-example`, a runnable
reference stdio server (`echo`, `wordcount`, a `review` prompt, a style-guide
resource) you can copy.

```toml
[[plugins]]                       # local stdio server
name    = "example"
command = "reasonix-plugin-example"
# startup_timeout_seconds = 60    # optional initialize + tools/list cap
# call_timeout_seconds = 600       # optional per-server MCP call timeout
# tool_timeout_seconds = { "generate_video" = 1800 }   # optional raw MCP tool names

[[plugins]]                       # remote server over Streamable HTTP
name    = "stripe"
type    = "http"
url     = "https://mcp.stripe.com"
headers = { Authorization = "Bearer ${STRIPE_KEY}" }
```

Enabled MCP servers start connecting automatically in the background after a
session begins, so chat stays usable while tools come online. Use `/mcp` or the
desktop MCP panel to refresh status, reconnect a server, inspect failures, or
disable a server for the current session. For a read-only config/runtime health
report across skills, hooks, packages, & MCP (without changing settings), see
[Capability diagnostics](./CAPABILITY_DIAGNOSTICS.md)
(`reasonix doctor capabilities` or **Settings → Diagnostics**).

An interactive caller waits only briefly for a cold server. If that wait ends,
the shared startup continues in the background rather than being killed &
restarted; retry the tool after it comes online. `mcp_startup_timeout_seconds`
(default `30`) bounds the full launch, authorization, initialize, &
`tools/list` sequence. `mcp_call_timeout_seconds` applies only after the server
is connected. Either value can be overridden per server.

Set `disabled_tools = ["write_file", "delete_file"]` in a server's `[[plugins]]` entry to hide selected tools. `.mcp.json` accepts the same extension.

- Names match `tools/list` exactly, before namespacing or prefix stripping. An empty list leaves every tool enabled.
- Hidden tools stay out of the registry, capability catalog, `/mcp` tool lists, & schema token counts, including cached schemas. Config saves preserve the list.
- Restart the session or disconnect & reconnect the server after editing it. An active session keeps its existing schema prefix.
- This controls the tools Reasonix exposes; it does not sandbox the server process.

**Already have an `.mcp.json`?** Drop it in the project root & Reasonix
reads it as-is: the `mcpServers` spec (`command`/`args`/`env`, `type`/`url`/
`headers`, `${VAR}` expansion) maps field-for-field onto `[[plugins]]`. Both
sources are merged; on a name collision `reasonix.toml` wins.

```json
{
  "mcpServers": {
    "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path"] },
    "stripe": { "type": "http", "url": "https://mcp.stripe.com", "headers": { "Authorization": "Bearer ${STRIPE_KEY}" } }
  }
}
```

**Upgrading from `0.x`?** Your old `~/.reasonix/config.json` is still read for its
`mcpServers` (honouring `mcpDisabled`) as a lowest-priority source, so MCP servers
keep working: move them into `reasonix.toml`'s `[[plugins]]` or a `.mcp.json` when
convenient.

## Custom instructions / 提示词怎么注入

Choose the scope before adding a prompt.

### One task / 单次任务

Type the instructions in chat. For a reusable prompt you invoke explicitly,
use a [custom slash command](#slash-commands).

直接在聊天框输入要求。需要反复手动调用的提示词可写成[自定义斜杠命令](#slash-commands)。

### Repository rules / 仓库规则

- Create `AGENTS.md`, or use the repository's existing `REASONIX.md` / `CLAUDE.md`,
  at the workspace root. For example: `- Run the project tests before reporting completion.`
- Use `AGENTS.local.md` for personal rules in that directory, or an instruction
  file in your Reasonix home for user-global rules.
- See [standing-instruction resolution](./SESSION_MEMORY_RETRIEVAL.md#instruction-resolution)
  for hierarchy, imports, & `/memory instructions` to inspect what loaded.

- 在工作区根目录创建 `AGENTS.md`，或沿用仓库已有的 `REASONIX.md` / `CLAUDE.md`。
  例如添加 `- 完成前运行项目测试。`。
- 当前目录的个人规则可放在 `AGENTS.local.md`；跨项目的用户规则放在 Reasonix 主目录中的指令文件。
- 层级、导入及查看已加载内容的 `/memory instructions` 命令见
  [常驻指令文档](./SESSION_MEMORY_RETRIEVAL.md#instruction-resolution)。

### User-wide persona / 用户级人设

1. In Studio, open **Settings → Persona → System persona**.
2. Fill **Start of the system prompt** and/or **Additional instructions**, then **Save**.
3. Start a new session, or wait for the existing session's next rebuild
   (for example, a model switch). Saving does **not** change the running session's prompt.

These settings supplement built-in guidance; they do not replace it. They are
stored in your user configuration, not a project's `reasonix.toml`.
See [System persona](./PERSONA.md) for configuration fields & limits.

1. 在 Studio 打开**设置 → 人设 → 系统人设**。
2. 填写**系统提示词开头**和/或**补充要求**，点击**保存**。
3. 新建会话，或等现有会话下一次重建（例如切换模型）后生效。
   **保存不会改变正在运行的会话提示词**。

这些设置补充而非替换内置指令，写入用户配置，不由项目 `reasonix.toml` 设置。
配置字段及限制见[系统人设](./PERSONA.md)。

## Slash commands

In an interactive `reasonix` session, built-in commands (`/compact`, `/context`, `/new`, `/clear`, `/rewind`,
`/tree`, `/branch`, `/switch`, `/todo`, `/model`, `/work-mode`, `/mcp`, `/skills`, `/hooks`,
`/memory`, `/goal`, `/output-style`, `/sandbox`, `/language`,
`/reasoning-language`, `/help`, `/version`) run
locally: `/help` lists them all. Built-in **skills** such as `/init`,
`/explore`, `/test`, & `/reasonix-guide` also appear in the slash menu & via
`run_skill` (bodies load on demand; only the index line is cache-stable). Use
`/reasonix-guide` when you need config or capability troubleshooting; it points
at `reasonix doctor capabilities` (see
[Capability diagnostics](./CAPABILITY_DIAGNOSTICS.md)). `/new` starts a new
session while saving the previous transcript for history/resume; `/clear` asks
for confirmation, then discards the current context without saving it. `/tree`
shows saved conversation branches, `/branch [name]` branches from the current
conversation tip, & `/switch <id|name>` loads another branch. **Custom commands** are
Markdown files under `.reasonix/commands/` (project) or `~/.reasonix/commands/`
(user): `review.md` becomes `/review`, a subdirectory namespaces it
(`git/commit.md` → `/git:commit`). The body is a prompt template; invoking the
command sends it as a turn.

In Studio, a finished reply has a "Branch into a new conversation" button. It copies the conversation up to that reply into a new session titled "<title> · branch" & leaves the original as it was. It needs a live turn boundary, so a session restored after a restart does not offer it.

### Subagent profiles

Subagent profiles are manual Skills with `runAs: subagent` &
`invocation: manual`. They are stored in the same project/global Skill roots as
the desktop settings page, so profiles created on either surface are immediately
available to the other after the session refreshes. In interactive chat, invoke
one with `/<name> <task>`; Reasonix runs an isolated child loop & keeps only
the task & final answer in the parent conversation.

The headless CLI provides explicit management & execution commands without
changing the ordinary `reasonix run` task semantics:

```bash
reasonix subagent list
reasonix subagent create reviewer --description "Review changes" --prompt-file reviewer.md --tools read_file,grep,bash
reasonix subagent edit reviewer --effort high --model deepseek-pro
reasonix subagent try reviewer "review the current diff"   # always read-only
reasonix subagent run reviewer "review and fix the current diff"
reasonix subagent delete reviewer --yes
```

`create` defaults to project scope when a workspace is available & to global
scope otherwise; pass `--scope project|global` to choose explicitly. `edit`
changes only explicitly supplied fields, & an empty value such
as `--model=` or `--tools=` clears that field. The profile editors deliberately
refuse custom-path or richer hand-authored Skills so they cannot discard
frontmatter, references, or scripts; manage those files through the Skills
workflow instead. Built-in profiles have no editable file, so `edit` accepts
only `--model` & `--effort` for them & stores the same per-name overrides as
the desktop settings page.

See [Subagent profiles](./SUBAGENT_PROFILES.md) for the complete CLI reference,
Skill file format, model precedence, safety behavior, & troubleshooting.

Context Engine v2 separates two intentionally different layers:

- **Standing instructions** come from hierarchical `REASONIX.md`, `AGENTS.md`,
  & `CLAUDE.md` files. Put rules here when they must be present on every
  relevant turn. User-global files load first, then workspace & deeper target
  directories; within one directory, `.local.md` variants win.
- **Rules** are Markdown files in `.reasonix/rules/`, `.claude/rules/` (project)
  & `<Reasonix home>/rules/` (user), subdirectories included.
  - A rule with no `paths:` frontmatter is delivered like the standing instructions.
  - A rule with `paths: ["src/**/*.ts"]` (a list or a comma-separated string) is
    delivered on the next turn after the session reads or edits a matching file,
    & is retracted if it stops applying.
  - Rules load user first, then project, so a later rule is the more specific one.
  - A file is limited to 32 KB & each of the two layers to 64 KB. What exceeds a
    limit is skipped & shown in capability diagnostics. Symlinks are not followed.
  - Neither layer touches the cache-stable prefix.
- **Background memory** stores one durable fact per Markdown file. Each fact has
  an immutable ID, monotonic revision, timestamps, independent `type`
  (`user`, `feedback`, `project`, `reference`) & `scope` (`project`,
  `global`), plus freshness metadata. Facts may be stale, so they never outrank
  the current request or standing instructions.

Before a turn that changed files may finish, Reasonix asks whether a check ran
after the last write. It recognises the common runners on its own (`go test`,
`pytest`, `npm test`, `make check`, `cargo test`, `tsc --noEmit`, & the like)
but it deliberately cannot tell `python deploy.py` from `python run_tests.py`.
A project that runs its checks through its own scripts needs no setup for this:
the agent names which command was the check when it signs the step off
(`complete_step` evidence with `kind: verification` & the command as run), &
the host proves from its own receipts that the command ran after the write &
passed. The agent decides only which of the commands it ran was the check;
whether it ran, exited zero, & did so after the write are never its to claim.

When a command ran that the host could not read as a check, & the host saw it
leave the tree as it found it, the turn ends with a warning: the miss is its own
blind spot, not evidence the work went unverified.

Two cases still fail. A turn that changed files & ran nothing at all, & one
whose unreadable command changed something: watched or merely unestablished.
The way out of the second is the citation above, a check the host recognises, or
`conclude_blocked`.

Declaring checks is the stronger, optional form. Name them in any
standing-instruction file, under exactly this heading:

```markdown
## Reasonix host checks

- verify: python -m pytest tests/
- verify: python scripts/screening.py --self-check
```

Every declared check must then have run since the latest write for the turn to
end, & the built-in classifier stops having a say: the project has defined
what verification means there. Entries are `- verify: <command>` (or
`* verify:`); ordinary instructions elsewhere in the file stay guidance &
never become gates.

The same section names the paths whose changes deserve the hardest review:

```markdown
## Reasonix host checks

- sensitive: src/auth/**
- sensitive: infra/network.tf
```

A change under a declared path requires `review` plus `security_review` before
the turn can end; everything else is scored by structure alone (an opaque write
the host cannot name a path for, or ten or more paths at once). Sensitivity is
declared rather than inferred, because a path's spelling cannot tell
`internal/auth` from `session_write_authority.go`.

Reasonix automatically recalls a small set of relevant facts before each real
user turn. It searches the raw user message, suppresses generic requests such as
"continue", prefers project facts over equivalent global fallbacks, down-ranks
stale facts, & appends at most four facts / 2,400 characters to the user turn.
This dynamic suffix does not rewrite the cache-stable system prompt or tool
schemas. Use `/memory recall` to see the selected IDs, scores, reasons,
freshness, budget, & suppression decision.

New, bounded, non-sensitive project/reference facts can be created
automatically with no setup or approval click. Global facts, user preferences,
feedback, updates, duplicates, sensitive/oversized content, & every `forget`
still require explicit confirmation. The storage layer makes the automatic
grant create-only, so it cannot overwrite a fact that appears concurrently.
A top-level headless controller may use the same one-shot low-risk create path;
sub-agents & headless surfaces without the owning scoped controller fail closed.

`forget` archives rather than permanently deletes. Every update snapshots the
previous revision; restore & archive recovery always create a higher revision
instead of overwriting history:

```text
/memory instructions
/memory recall
/memory revisions <id-or-name>
/memory restore <id-or-name> <revision>
/memory archived
/memory recover <archive-path>
```

The desktop Context Center shows the same provenance, conflicts, revision
history, recall trace, & recovery actions. Opening its Suggestions tab scans
recent local user turns automatically; candidates are deduplicated against both
memory scopes & instruction bodies, but nothing is saved until the user
accepts it.
Legacy facts are upgraded in place with deterministic IDs & revision 1;
missing scope is inferred from the containing directory. Migration is
idempotent, old clients retain safe routing, & legacy Memory v5 transcripts
remain readable. For the complete behavior & privacy/cache contract, see
[`Context Engine v2`](SESSION_MEMORY_RETRIEVAL.md).

```markdown
---
description: Review the staged diff
argument-hint: [focus-area]
---
Review the staged diff. Focus on $ARGUMENTS, list bugs with file:line.
```

`$ARGUMENTS` expands to all space-separated args, `$1`…`$N` to positional ones.
MCP prompts also appear here as `/mcp__<server>__<prompt>`.

## Embedded documentation retrieval

Reasonix bundles the Markdown files from `docs/` into each CLI & Desktop
build. The read-only `docs` tool searches that exact offline corpus with local
BM25 retrieval & can read a complete matching section with source provenance.
The agent should use the tool before web search or assumptions when a question
concerns Reasonix configuration, CLI/Desktop behavior, permissions, MCP, memory,
recovery, providers, or maintainer workflows.

No setup, network connection, vector database, or embedding service is needed.
Search results prefer the query language while retaining explicit `en`,
`zh-CN`, audience, & catalog filters. Balanced & Delivery profiles expose the
tool directly; Economy connects the `docs` source on demand. Every result reports
the product version, immutable source revision, & corpus SHA-256 digest. The
embedded manifest is bound to the candidate's `docs/*.md` & build identity, so
an online page cannot silently replace version-matched local guidance.

Use `/docs` to inspect the bundled corpus identity & usage examples without
calling a model. Use `/docs <question>` (for example,
`/docs how to configure an MCP server`) to make Reasonix search the corpus
locally first & then pass the matched sections to the currently configured AI
for a sourced answer. This command path does not depend on the model deciding to call
the `docs` tool, while ordinary natural-language questions may still use the
tool automatically. Existing custom commands & compatible plugin or skill
aliases keep ownership of `/docs`; when that happens, CLI & Desktop normally
expose the built-in corpus as `/reasonix:docs` instead. If that qualified name is
also already owned, Reasonix selects the next free `reasonix:`-qualified fallback
without displacing it.
Pull requests that change user-visible CLI, Desktop, configuration, provider,
permission, or tool behavior must declare whether embedded documentation was
updated. When no documentation change is needed, the declaration must explain
why the existing version-matched guidance remains correct.

## Goal

Goal is the unified runtime for long-running objectives. Reasonix keeps working
until the goal is complete, blocked, paused, or cleared. Ordinary chat never
changes collaboration mode implicitly; choose Goal in the composer or use
`/goal` to start a long-running objective.

The desktop plan fold & the terminal footer show a goal's state, turns, requests, tokens, & active work time, & name the stop cause when it is not running.

Goal has no default model-round, cross-Run turn, wall-clock, or numeric
no-progress limit. It continues until completion, a genuine user/external
blocker, manual stop/pause, an unrecoverable external error, or an explicit
user-selected budget. To place an optional ceiling on an unattended loop, set:

```toml
[agent]
goal_token_budget = 20000000
```

The default is `0` (off). Reaching a positive token budget produces one summary
& a resumable `budget_spend` pause. `/goal resume` grants a fresh configured
slice while cumulative Goal statistics remain intact. Explicit positive
`max_steps`, task time, & task cost budgets remain available as well.
Progress is goal-scoped & novelty based:
new read/search results, mutations, verification, todo/signoff changes, &
reviews advance the goal; an exact tool/argument/result repeat does not.
Cumulative turns, tokens, real provider requests, & active work time are
tracked & shown as statistics; a token limit appears only when explicitly
configured. A paused goal keeps its todos, Delivery
checkpoint, & runtime history: use `/goal resume` to continue, or `/goal
pause` to pause a running goal manually. `/goal status` shows turns, requests,
tokens, & work time. Repeated host failures, zero-evidence rounds, & Todo
stall thresholds inject a strategy redirect & reset their intervention epoch;
they do not pause the Goal. At the end of every goal turn
the model reports its disposition through the structured `update_goal` tool
(continue/complete/blocked); when no report arrives, an independent bounded
evaluator judges the turn once, & any evaluator failure pauses the goal
instead of continuing silently.

For complex work, write the objective as a
[task contract](./TASK_CONTRACT.md): Context, Request, Output format,
Constraints, & Pause policy. Goal mode treats those sections as the boundary
for autonomous work. It keeps going with sensible defaults unless the next step
requires an irreversible or externally visible operation, a scope change, or
information only the user can provide.

Legacy simple/write/research classes are still inferred for sidecar & CLI
compatibility, but they no longer select an execution quota. There is no
separate research runtime to configure. Goal state stays in the normal session sidecar, progress
comes only from novel host receipts, canonical todos, `complete_step`, review
& the Delivery checkpoint, & completion is decided by Delivery readiness
plus the bounded Goal evaluator. Legacy `.reasonix/autoresearch/<task-id>/` archives are
read-only: an explicit old path can be recovered as an ordinary Goal, but new
runs never create or update those directories. Deprecated budget flags are
accepted for compatibility but are hidden from help & completion.

## Scheduled runs

A schedule makes Reasonix run a read-only task for you at a time you chose & leave the result waiting. Create
& manage them in Studio under Settings, Automation, Scheduled runs, or with the command line below.

```bash
reasonix schedule add --every 2h --prompt "Summarize what changed in the open TODOs" --workspace ~/src/app
reasonix schedule list
reasonix schedule pause <id>      # pause-all, resume, resume-all, renew and rm work the same way
reasonix schedule tick            # claim and run what is due now, then exit
```

- **A person confirms it.** `add`, `resume`, `renew`, `rm`, & `resume-all` need a terminal. `add` shows the whole
  plan (prompt, folder, model, budget, expiry) & asks you to type back its short id; `list` shows who created
  each one. A command run by a tool, a pipe or a scheduler is refused.
  - The host marks every subprocess it starts for the agent with `REASONIX_AGENT_CHILD=1`, & these commands
    refuse when it is set, so an agent that opens its own pty is stopped too.
  - That is a guard against accidents & a trick, not a boundary: a child can clear its own environment, &
    only the sandbox confines what an agent can do.
- **When it runs.**
  - Studio ticks while it is open, with a window or a tray icon showing; a kernel nobody can see, or one with
    no parent that ends it, never starts a run. One kernel at a time ticks.
  - Otherwise call `reasonix schedule tick` from the operating system's scheduler (cron, launchd, Task
    Scheduler).
  - Every tick goes through the store's own budget & expiry checks, so neither route can bypass them.
- **Trusted folders only.** A schedule's folder must be a project you have trusted in Studio or the terminal UI.
  Anything else is refused by the kernel (`schedule.workspace_unknown`), & trust is checked again at every run:
  withdrawing it stops the schedule's runs.
- **Read-only.** A run reads files in its folder & writes nothing. Anything that needs your approval is parked
  for you & never answered on your behalf.
- **Ceilings.** `[schedule]` in your user config can change them; a repository's `reasonix.toml` can only
  tighten them.
  - One run at a time, & by default at least 60 minutes between runs (never under 10).
  - Per run: 250,000 tokens, 40 steps & 15 minutes.
  - 4 runs a day for one schedule & 6 for all of them, & a lifetime budget per schedule.
  - A 30 day expiry that only you renew.
- **Late & missed runs.** Only the latest slot counts. It still runs if it is at most 15 minutes late (never
  more than a quarter of the interval); otherwise it is recorded as skipped & not made up.
- **The model is pinned** when you create the schedule, from your own configuration. If it later becomes
  unavailable the run fails & says so.

## @ references

Embed `@` references in a message & Reasonix resolves them before sending, as
tagged context blocks: `@path/to/file` (or `@dir`) injects a local file's
contents (or a directory listing), & `@<server>:<uri>` injects an MCP
resource. A local path is only treated as a reference when it actually exists,
so ordinary `@mentions` stay literal. Typing `/` or `@` opens an autocomplete
menu: slash commands, or hierarchical file navigation (one directory level at a
time, descend into folders) plus MCP resources.

- **Line snapshots:** `@path/to/file:10-20` attaches source lines 10 through 20,
  inclusive & starting at 1. The file is read when the message is sent, with
  its original start & end lines recorded for accurate citations.
- **Paths:** keep the existing space escape spelling, e.g.
  `@src/my\ file.go:10-20`. Only a final digits-only range suffix is recognized;
  Windows drive colons are preserved.
- **Literal mentions:** if the path does not resolve to an existing local entry,
  the token stays literal, including `@alice:1-2` & `@10-12`.
- **Refusals:** for existing paths, zero, inverted, or out-of-file ranges produce
  a visible notice without falling back to the whole file. Ranges require a
  readable regular text file; selected text over 64 KiB is refused rather than truncated.
- Whole-file references & text selected in the workspace viewer remain
  available.

In Studio's file panel, right-click one file or folder:

- **Copy path** copies its absolute workspace path.
  It is available once the workspace reports an absolute root.
- **Copy reference** copies an `@` token to paste into the composer. Spaces &
  tabs are escaped; folder references end in `/`. Names the reference grammar
  cannot represent, or whose final whitespace the composer would trim, disable
  this action.

Paths containing `:` disable Copy reference because they can be interpreted as
MCP resources instead of workspace entries.

Copying does not open the entry or send a message.

## Two-model collaboration

`reasonix setup` manages providers, model lists, credentials, connection tests,
& the default model. It stages changes until Save & exit, & synchronizes
provider access with the desktop app. See the [CLI reference](./CLI.md#configure-providers).
Running two models together (executor + planner, separate cache-stable sessions)
is a one-line edit afterwards: set `planner_model` to any other enabled provider:

```toml
[agent]
planner_model = "deepseek-pro"   # used as the low-frequency planner
```

The planner sees loaded `REASONIX.md` / `AGENTS.md` memory & a small read-only
research tool set, so it can inspect relevant files before handing a plan to the
executor. Writer & workflow tools remain executor-only.

Reasonix routes each turn deterministically without another classifier model:
questions, short follow-ups, clear atomic edits, & bounded read-only actions
go straight to the executor; bounded implementation work may receive a short
light plan. Ambiguous, cross-surface, structured, high-risk, active-Goal, or
Delivery work receives a full plan unless the request is clearly atomic or
read-only. Explicit Plan Mode
remains a separate host workflow & is never planned twice. An explicit
`plan first` / `先规划` request forces planning, while `just do it` / `直接改`
goes directly to the executor. Execution boundaries are recognized across the
request, not only at its beginning, while quoted examples are ignored. Bare
plan-first requests continue from the planner to the executor automatically.
Requests that explicitly say to wait for confirmation pause at the host
approval boundary & continue to the executor after approval. Only an
explicit `plan only` / `不要执行` request ends the
current turn with the plan persisted & no execution; a later user instruction
can continue in the same session. The phase detail records a privacy-safe route,
depth, & reason code for diagnosis without logging the user prompt.

Light plans contain a compact objective, at most four ordered steps, likely
touchpoints, & the main verification. Full plans distinguish verified from
candidate touchpoints & add relevant non-goals, risks, acceptance criteria,
command-level verification, & rollback guidance when the operation is hard to
reverse. These contracts are part of one stable planner system prompt; only the
small per-turn depth instruction is appended to the user turn, preserving the
planner's prefix cache after the one-time prompt upgrade. The host also gives
light & full research different per-turn round budgets. If a planner still
does not finalize after its bounded research & finalization round, ordinary
plan-and-execute work continues with the executor using the original task.
Plan-only & approval-gated requests remain fail-closed, & the incomplete
planner turn is rolled back instead of leaving an unusable continuation tail.

Reasonix manages normal execution automatically: if an active todo produces no
new completion, unique read, command, or mutation for 8 tool-call rounds, the
host asks the executor to reassess. In Goal mode, the later threshold forces a
smaller step, different tool/approach, focused delegation, or a real blocker
report, then execution continues. Exact repeats do not count as progress; new
host-observed work renews the lease. Two-level task lists keep
the same single-current contract: the active level-1 sub-step is the one
`in_progress` item while its level-0 phase stays `pending`; sub-steps are worked
& signed off in order, & once every sub-step has completed the phase itself
becomes `in_progress` for its own final sign-off.

Existing `[agent].max_steps` & `planner_max_steps` keys remain syntactically
accepted during upgrades, but their values are ignored & removed with a
one-time notice. This prevents a stale hidden limit from truncating automatic
progress or inherited subagent work. Use the one-off CLI `--max-steps` flag when
an explicit run budget is needed.

**An ordinary chat task has no limit of any kind by default**: not rounds, not
tokens, not time, not money. It runs until the model finishes, an adaptive
guard decides it stopped making progress, or you stop it.

One such guard is the **perseveration guard** (a model stuck echoing one block):
it detects when the model emits the same short block of text or reasoning
byte-for-byte.

Detection is **on by default**, but it only reports: a byte-identical block is
sometimes legitimate output: printing a value 300 times, a run of identical
table or log rows, a page of `=` or `A`, so nothing is cut & nothing reaches
the model unless you opt in.

A detected loop is surfaced through the progress-watch channel as a
`perseveration` notice, & the run goes on.

The notice is said once per loop episode: while the same loop keeps tripping the
guard it stays quiet, & it is said again only after a block that does not trip
the guard in between. The user's `progress_watch.pause` setting is what ends the
run on a detected loop.

Cutting the stream & nudging a retry is opt-in with
`[progress_watch].perseveration_retries` (a global default) or a per-provider
`perseveration_retries` on a `[[providers]]` entry, which overrides the global
value for that provider:

```toml
[progress_watch]
perseveration_retries = 0   # the default: report a detected loop, never cut

[[providers]]
name = "deepseek"
perseveration_retries = 1   # this provider also cuts and retries once
```

At `0` a detected loop is only reported, as above.

A **positive** value also cuts the stream, shows the user a
`[retrying (N) avoiding perseveration]` interjection, appends a host-authored
nudge through the mid-turn steer path, & retries up to that many times; once
the budget is spent the run stops resumably with a perseveration pause.

Before retrying, it trims the loop from the turn back to the phrase & its last
repetition, so the retry resubmits evidence of the loop rather than all of it.
The trim reaches both the transcript & the stored turn, so the two never
diverge.

Setting the key negative disables the guard entirely.

Rounds are deliberately not an axis. A turn that reaches a high round count
without spending much is one whose rounds are individually cheap & fast,
which is the case least worth interrupting. Use the one-off `--max-steps` flag
when you specifically want a run bounded by rounds.

Subagent skills inherit the executor model by default. Set `subagent_model` to
run them on another configured model, or use `subagent_models` to override only
specific skills such as `review` or `security_review`.

Subagents delegate in layers: the root is depth 0, & `max_subagent_depth`
(default 8, a stop against a model delegating to itself without bound; 0 removes
it, 1 is the single-layer boundary) is the deepest layer with recursive tools.
`max_subagent_concurrency` & `max_parallel_writers` default to 0, no limit:
write claims, not a count, keep writers apart. A project's `reasonix.toml`
cannot set any of the three. A 429 under heavy parallelism is retried with
backoff & `Retry-After`.

Use `read_only_task` when planning needs isolated, deeper research without
granting write-capable delegation. Use `read_only_skill` when the same need is
best expressed through an existing skill. Both run ephemeral read-only
subagents with only read-only research tools plus safe foreground bash, return
only the final answer, & do not create resumable subagent transcripts.
Read-only nested delegation may be available until `max_subagent_depth` is
reached, but writer-capable `task` / `run_skill` remain unavailable inside these
read-only child registries. Execution settings share one tool surface: call
`use_capability` for `read_only_skill` & other optional tools. Subsequent
writer calls still pass through Permissions/Sandbox.

Every strict read-only child is built through one shared construction
pairing, `RunReadOnlySubAgentWithSession` / `NewReadOnlyAgent`, which marks
the child permanently read-only & applies a final registry filter. The filter
removes writers, destructive MCP targets, readers from unauthorized servers,
& every host-mutating tool. User-installed & project-configured servers are
authorized immediately. Eligible readers may still start on demand. These are
the strict read-only entrances:

| Entrance | Purpose |
| --- | --- |
| `read_only_task` | Isolated read-only research child from the main session |
| `parallel_tasks` (read-only) | Concurrent read-only research children |
| `fleet` with `read_only: true` | Parallel profile-aware batch (forced read-only per item) |
| `read_only_skill` | The same isolation driving an existing skill |
| `reasonix review` (CLI) | Read-only review of a diff or branch |
| Desktop preview/review subagents | Read-only desktop analysis surfaces |

`reasonix review` treats the checkout it reviews as untrusted input & runs
only your own configuration:

- The review skill is the built-in one, or one in your Reasonix home or
  home-directory skill folders. No project skill directory is read, so a
  `<root>/.reasonix/skills/review` never replaces it.
- Tools & their sandbox, including `[tools.search]` `engine` & `rg_path`,
  come from `<Reasonix home>/config.toml`, never from the checkout's
  `reasonix.toml`.
- Hooks are only the ones you configured under the Reasonix home: the global
  `settings.json` & installed plugins. Project hooks from the checkout
  (`<root>/.reasonix/settings.json`) never run, & the interpreter those hooks
  use comes from your own `[tools.shell]`.
- Review hooks start in the checkout root so they can inspect it, but a bare
  command such as `python` never resolves to an executable the checkout ships:
  the hook process runs with `NoDefaultCurrentDirectoryInExePath=1`, which stops
  `cmd.exe` on Windows from searching the current directory first.

The model & provider still resolve from the merged config, as in a session.

In persisted sessions, `parallel_tasks` & `fleet` return a bounded preview
plus one `Subagent reference` per completed child instead of concatenating every
full answer into a truncation-prone tool result. The parent can call
`read_subagent_result` with that reference & page by `offset_bytes`; results
are scoped to the current conversation lineage & workspace. Headless runs
without a persisted parent session remain ephemeral & receive fair bounded
previews, but cannot mint durable references.

A sub-agent that is still running can be sent guidance:

- The model calls `task` with `task_id` set to the sub-agent's `sa_...` reference
  & the guidance as `prompt`. You send it from Settings or the sub-agent's view.
- The sub-agent reads it at its next tool call, framed as coming from the
  delegating session (or from you). Its own approvals still apply.
- If the sub-agent has already finished, `task_id` continues its transcript
  exactly as `continue_from` does.
- `max_subagent_steer_bytes` & `max_subagent_steers_per_minute` bound one
  message & the rate (user config only; Settings > Tools > Guidance to running
  sub-agents; `0` lifts a limit).

The interactive two-model Planner uses a dedicated construction path
(`NewPlannerAgent`): it still blocks bash, file writers, & ordinary writers,
but may call authorized, non-destructive MCP through the fixed
`use_capability` proxy without requiring `readOnlyHint`. Direct `mcp__*`
schemas never enter the Planner tool list, so MCP install/connect churn does
not change the Planner cache prefix after the one-time schema upgrade. Missing
`readOnlyHint` no longer blocks the Planner; tools with `destructiveHint` are
zero-exec & should be written into the plan for the Executor.
In Balanced two-model sessions the Executor has its own frontend for the same
stable proxy, so an `auto_start=false` or destructive capability discovered by
the Planner remains callable by capability ID after handoff. Planner &
Executor ledgers/audits stay isolated & only the Host connection is shared.

Ordinary `task` / `fleet` sub-agents also get the same fixed proxy (session-
shared Host & connections, per-agent frontend/ledger) & may call installed
or project-configured MCP without `readOnlyHint`. Those calls use the trusted
MCP permission path (live authorization plus explicit deny only); writer &
destructive calls are still serialized, recorded as mutations, & subject to
Delivery evidence/lease guards rather than Planner handoff. Strict
`read_only_task` / `read_only_skill` / review sub-agents share the stable proxy
schema & connection reuse but keep the strict execution gate
(`authorized && readOnlyHint && !destructiveHint`). Profile `allowed-tools`
MCP names convert to capability-id allowlists on the proxy; children never
inherit dynamic `mcp__*` schemas.

Inside a strict child, `use_capability` re-checks the resolved target before
commit/permission/hooks/execution. An unconnected eligible MCP reader may start
on demand from the current schema cache. Before `tools/call`, cached
`readOnlyHint`/`destructiveHint` facts are checked against the live
initialize/tools-list result; a reader-to-writer change or destructive promotion
means zero executions & a normal retry through the current boundary. A
schema-only change refreshes the cache for the next session without interrupting
the authorized call. Runtime enablement, authorization, & the complete
connection identity are checked again immediately before dispatch, so a
same-name client from another project/tab cannot be reused accidentally. An
unauthorized server cannot raise privileges there. This strict-child boundary
is narrower than the dedicated Planner: the Planner accepts authorized opaque
non-destructive MCP, while a strict child requires an explicit reader hint &
never exposes writers at all.

Choose the startup execution setting with
`--preset balanced|delivery` (for example, `reasonix run --preset
delivery "fix & verify this bug"`). Legacy `--profile economy|balanced|delivery`
still works (`economy` maps to `balanced`). Both execution settings share the same
provider-visible core tool surface: direct read/bash/edit/write, background-shell
lifecycle tools, `ask`/`compress`/`recall` when registered, & the stable
`use_capability` proxy for optional tools (search, MCP, skills, subagents, docs,
web_fetch, & so on). Calling `use_capability` never expands the top-level
provider schema, so the prompt-cache tool prefix stays stable across execution
settings.

What differs by execution setting is host policy (planning route, verification
intensity, independent review floor), not the tool list:

- **Balanced** (default): auto light/full planning by risk, risk-tiered
  verification, conditional independent review on medium-risk multi-file work.
- **Delivery**: full acceptance criteria, full verification, forced independent
  review on medium+ risk, & security review on high-risk work. Mutations &
  verification commands are blocked until a concrete acceptance list exists; a
  changed result cannot finalize until it has been reviewed, verified after the
  latest mutation, & signed off with `complete_step`.

Meta tools such as `task`, `run_skill`, & `review` are not counted as mutations
by themselves; only real child writes are. Read-only analysis remains available
without forcing a write.

Inside an interactive TUI session, use `/preset` to inspect the current choice or
`/preset balanced|delivery` to switch it. `/work-mode` & `/profile` are
compatibility aliases. The switch updates the execution setting in place without
rebuilding the controller, preserves history, the session path, leases, & the
Ask/Auto/YOLO posture, & is rejected while a turn, approval/question, background
job, or another runtime switch is active. This command changes only the current
session & does not persist a new global default. Because the provider-visible
tool surface is unified, switching execution settings does not create a new tool-schema
cache prefix.

Desktop tabs expose the same three choices (shown as Light / Balanced / Delivery)
& dual-write `agentPreset` with legacy `tokenMode` (`economy`/`full`/`delivery`)
for one compatibility version.

For interactive frontends, Plan Mode is always an explicit user choice. Select
Plan in the desktop collaboration-mode control or cycle to Plan with
`Shift+Tab` in the CLI. Reasonix first drafts a plan, then waits for approval
before the workflow switches to implementation. Tool calls made while drafting
still use the current Permissions & Sandbox. Legacy `agent.auto_plan` &
`agent.auto_plan_classifier` values are ignored & removed from the user config
during upgrade. The visible reasoning language can be changed with
`/reasoning-language auto|zh|en` in the
session, or `reasonix config reasoning-language auto|zh|en` in a shell/script.
Pass `--local`
to the reasoning-language shell command only when you intentionally want a
project-local override.

The why behind separate sessions (keeping each model's prefix cache-stable) is in
[`SPEC.md` §3.5](./SPEC.md#35-two-model-collaboration-coordinator).

## Free web search with SearXNG

`web_search` can use a [SearXNG](https://docs.searxng.org/) instance that you run yourself, so searches cost nothing. Reasonix does not start it.

```
mkdir -p ./searxng/config/ ./searxng/data/ && cd ./searxng/
docker run --name searxng -d -p 8888:8080 -v "./config/:/etc/searxng/" -v "./data/:/var/cache/searxng/" docker.io/searxng/searxng:latest
```

(the command is from the SearXNG documentation). SearXNG answers JSON only when its `settings.yml` allows it; put this in `./config/settings.yml` & restart the container:

```yaml
use_default_settings: true
search:
  formats: [html, json]
```

Then, in your user config file (a project file cannot set these):

```toml
[tools]
web_search_backends = ["searxng"]
searxng_url = "http://localhost:8888"
```

A backend counts as not answering when:

- the request fails, or the status is not 200;
- the body is not JSON, or no results came back.

Each time that happens Reasonix shows a notice naming the backend & the cause, then tries the next one. If none answers, the model receives `search.all_backends_failed`.

- Engines inside SearXNG that rate-limit you do not fail a search while one engine still answers.

In Settings, **Web access** has a **Test connection** button beside the address. It saves the field, then sends one search to the saved address, follows no redirect, uses no proxy, & says why the instance does not answer.

It never connects to a link-local, cloud-metadata or unspecified address; a loopback or local-network address is fine. The model is told the same code when a real search fails.

| Code | Meaning | What to do |
|---|---|---|
| `search.searxng_json_disabled` | The instance answered 403. SearXNG does that when `json` is not in `search.formats` of its `settings.yml`; a reverse proxy in front of it can also answer 403. | Add `json` to `search.formats` & restart it; if that is set, look at the proxy. |
| `search.searxng_unreachable` | Nothing answered at the address. | Check that it runs & that host & port are right. |
| `search.searxng_not_searxng` | It answered 200 but not with SearXNG's JSON results. | Point at SearXNG itself, not a login page or another service. |
| `search.searxng_redirected` | The address redirects. | Enter the final address, for example the `https` one. |
| `search.searxng_address_refused` | The test will not connect to this address (link-local, cloud metadata or unspecified). | Use a loopback or local-network address for a self-hosted instance. |
| `search.searxng_status` | Any other HTTP status, for example 429 or 500. | Retry later or read the instance's log. |
- Results are third-party content & are labelled as such to the model.

### Paid fallback: the DeepSeek Search API

Add `"deepseek_api"` after `"searxng"` to let `web_search` fall back to DeepSeek's [Search API](https://api-docs.deepseek.com/guides/search) when the free backend did not answer.

```toml
[tools]
web_search_backends = ["searxng", "deepseek_api"]
```

- It uses the key of a provider you configured for `api.deepseek.com`.
- DeepSeek lists the price as $0.75 per 1,000 successful requests (pricing page, read 2026-10-17); it bills only a 200 response with results, & announces the billing start date separately.
- The first time a search would reach it, a card shows the price & the query that would be sent to DeepSeek. Allow once, allow for the session, or always allow, which records `web_search_paid_allowed = ["deepseek_api"]` in your user file.
- After you choose always allow, the queries the model sends are no longer shown one by one before they go to DeepSeek.
- No approval mode answers that card for you, & a project file cannot record the allowance.
- Without an answer the model receives `search.free_failed_paid_needs_consent`. A 402 reaches it as `search.insufficient_balance`.
- Each successful paid request is counted in the usage view under its own source, `deepseek-search`.

### Paid fallback for fetching pages

`web_fetch` can fall back to DeepSeek's [Fetch API](https://api-docs.deepseek.com/guides/search) when this machine could not read a page.

```toml
[tools]
web_fetch_backends = ["local", "deepseek_api"]
```

- `local` is the fetch from this machine & is free. It counts as not answering when the request fails, the status is not 2xx, or no text came back.
- DeepSeek lists the same price as for search, $0.75 per 1,000 successful requests; a request is billed only when it returns page content.
- The first time it would be used, a card shows the price & the address that would be sent to DeepSeek. Agreeing to search is not agreeing to fetch: always allow records `web_fetch_paid_allowed`.
- An address on your own network is never sent. That covers loopback, private & link-local addresses, & names that resolve to them.
- So are names that cannot be public, even when this machine cannot resolve them: a single label such as `jira`, or a name under `localhost`, `local`, `internal`, `lan`, `home.arpa`, `invalid`, `test`, `example` or `onion`. Both are refused with `fetch.internal_address`.
- The whole address, including its query string, is sent to DeepSeek as written. The card shows it in full; after you choose always allow it is no longer shown each time.
- Pages are third-party content. Each successful paid fetch is counted in the usage view as `deepseek-fetch`.

## Letting a model watch a video file

`read_video` has two ways to look at a video.

- Frames: ffmpeg samples still images, which loses audio & the order of fast events.
- Natively: the MP4 itself is handed to a model that watches video, with no ffmpeg in between.

Native needs two declarations in the provider entry of your user config: the models, & how a file reaches them.

```toml
[[providers]]
name = "dashscope"
video_models = ["qwen3-vl-plus"]
video_protocol = "inline_data_url"   # or "moonshot_file"
```

- `inline_data_url`: the file travels inside the request as a `video_url` data URL. DashScope's documentation (read 2026-10-17) limits the encoded string to under 10 MB, so Reasonix caps the file at 7.5 MB.
- `moonshot_file`: the file is uploaded once (`POST /files`, `purpose = "video"`) & the request names it as `ms://<id>`.
- Moonshot's file API (read 2026-10-17) allows 100 MiB per file & 10 GiB per organization, & does not say how long a file is kept.
- A file the vendor no longer holds is uploaded again once. Files stay in your organization's storage until you delete them there.
- A model that is not listed in `video_models`, or an entry with no `video_protocol`, keeps getting frames. Nothing is guessed from a model or host name; an explicit empty list means "no model here watches video".

`read_video` takes `mode`: `auto` (default) sends natively when the selected model offers it & the file fits, otherwise samples frames & says why; `frames` always samples; `native` refuses with a code if the file cannot be handed over.

- Only MP4 is sent natively; any other container is sampled into frames (`video.native_container_unsupported`).
- To lower the size limit, set `[tools] video_native_max_bytes` in your user file; a project file cannot set it, & it can only be lower than the protocol's own limit. A refusal names which limit stopped it (`video.native_too_large`).
- The model sees the video on the one request that follows the read. After it answers, later requests carry a one-line note instead, so a long file is not resent every turn; call `read_video` again to look again. The session file keeps a reference to the file, not its bytes.
- The file is read from disk when the request is built. A file that changed since it was read is not sent (`video.file_changed`), & one that is gone is reported as `video.file_missing`.
- Only a video this process's `read_video` handed out is ever opened; a reference from a restored or imported session is not, & is reported as `video.file_unavailable`.
- Sub-agents do not get native video; they use frames.
- Where there is no OS sandbox, `read_video` still asks before its first use, as before; choose always allow on that card or add a rule for `read_video` to stop being asked.

Not built, & why:

- Gemini: its video input is in the native Gemini API (inline data, the Files API, YouTube URLs); the OpenAI-compatible page does not list a video content part, & Reasonix reaches Gemini through that endpoint.
- Zhipu GLM: the documentation shows `video_url` with a public HTTPS address only & says nothing about base64 or limits, so a local file cannot be sent without Reasonix uploading it somewhere.

## Cross-project task dispatch

Use this when one project needs an answer from another project's session, rather
than letting the current session edit across project roots. Session messaging
& dispatch are experimental & enabled by default. An explicit user setting
of `false` remains disabled after upgrading.

Start from a **local session in Reasonix Studio**; terminal/protocol sessions cannot open the
receiving session.

1. Add the target folder to your projects in the sidebar & open it. Answer its
   workspace trust question there before dispatching. The target must be an
   existing directory in your project list; use its full path if several projects
   share a folder name.
2. If you previously disabled either switch, open **Settings → Agent behavior →
   Messages between sessions (experimental)** in the sending session. Enable
   **Turn on session messages** & **Let the model hand a task to another session**.

   These save to your user config, not
   `reasonix.toml`. They apply between turns; if a turn is running, send the task
   on the next turn after saving. No session restart is needed for these UI
   switches.
3. Make a concrete request, including the context the other project needs:

   > In `/work/shop-web`, we need to show an order's delivery status. Hand a task
   > to the `shop-api` project at `/work/shop-api`: inspect its order-status API,
   > report the endpoint, response fields & possible status values, & do not
   > change files. Bring its answer back here & explain how this frontend
   > should call it.

   The model uses `dispatch_to_project` to open a session in the target project.
   Later dispatches from this sender to the same project reuse that dispatched
   session while it remains open; they do not take over an arbitrary existing
   conversation.
4. You can inspect the work in the target project's session. When its turn ends,
   its final answer is sent back automatically to the **sending session**, as a
   message labelled as data from the other session.

   Return to the sending
   conversation for the reply & the model's continuation. The initial dispatch
   receipt only confirms delivery, not completion.

   If you paused the receiving
   queue yourself, standing consent does not resume it: resume it to process the
   queued task or reply.

The default user configuration is equivalent to the following. Set `dispatch`
to `false` to disable task dispatch, or `enabled` to `false` to disable all
session messaging:

```toml
[peers]
enabled = true
dispatch = true
```

**Consent & permissions.** Enabling dispatch is standing consent for tasks &
replies between the paired sessions: there is no separate message-approval card
for each one.

Ordinary messages between unpaired sessions still need approval
unless you separately release the receiving project under **Projects allowed through**.

That list is optional for dispatch & is not workspace trust; releasing a
project skips incoming-message consent, not tool permissions or sandbox rules.
You can revoke a released project there.

A newly dispatched session inherits the sender's model, preset, approval mode
& planning mode.

In particular, a YOLO sender opens a YOLO session: the target
project's `ask` permission rules are auto-allowed in that mode, while `deny`
rules still hold.

Workspace permissions & sandbox restrictions still apply;
dispatch consent is not a promise that no files will change. Choose the sender's
mode & task scope accordingly.

**Trust & limits.** Naming an undecided project already in your sidebar can
trust it automatically where whole-workspace trust is allowed. A declined
project is refused.

If trust needs a user answer, its pane opens with the trust
question & the task is **not sent**: answer there, then ask to dispatch again.

For a folder not yet in your project list, add it yourself, or let the model
request `open_projects`; its card lists the paths & requires your explicit
approval even in YOLO mode before adding or trusting them.

One setting relaxes this:

- With the user-only `peers.open_nested = true` (also a switch in Settings), a call whose folders are all strictly inside the asking session's own workspace, after links are resolved, is added, & trusted without the card, & a notice lists the paths.
- Any folder outside the workspace brings the card for the whole call.
- It is off by default, & a project's `reasonix.toml` cannot turn it on.
- A trusted folder's configuration can run programs, so turn it on only for a repository you trust.

`open_projects` is unavailable in plan mode until the plan is approved.

Dispatch refuses unknown or ambiguous projects & the current project itself
(work locally or use a sub-agent instead).

The default ceilings are one dispatch
level & eight open dispatched sessions per sender; user-only
`peers.max_dispatch_depth` & `peers.max_dispatched_sessions` can change them
(`0` removes a ceiling).

A workspace-bound agent composition cannot dispatch
into another workspace.

Disabling dispatch also stops automatic replies. Pairings & replies survive
model switches & extension reloads within the same conversation. They are
held in memory, so do not rely on them surviving an application restart.

## Letting the model change a setting

The model has a `setting` tool. When something it needs is switched off, such as handing a task to another project, it can ask you to turn the switch on instead of sending you to Settings.

A refusal that a setting would lift ends with `(fix: setting ...)`. The tool can also list settings by the words of their id.

- Nothing changes until you answer a card. It names the setting, the old & the new value, & when the change takes effect. It is worded by Reasonix; the model's own reason is only quoted under it.
- Every setting has a class in the code. A preference (a font, a retry count) can be agreed once for the rest of the session. An elevated setting (messaging between sessions, dispatching to another project, a protection the model could otherwise loosen) is asked every time, in every approval mode including YOLO.
- Boundary settings (approval mode, sandbox, network, rules, hooks, provider keys, & addresses, safety limits, & the switch for this tool) are never changed by the model. It can only point you at them (`op=open`).
- The card shows the whole new value; a value too long to show is refused instead of cut. The change is written to your user file, a project file cannot grant it, & values are checked with the same rules as the Settings screen.
- At most three proposals are put to you per turn, & none while plan mode is on (the model can still look at settings & point you at one).
- To remove the tool, set `[tools] setting_tool = false`, or leave `setting` out of an explicit `[tools] enabled` list.
## Google Gemini, native (experimental)

The `gemini` provider kind speaks Google's Interactions API. It is experimental: it was written from Google's documentation (read 2026-10-17) & has not been run against the real endpoint, so expect rough edges & report them.

Install the **Google Gemini, native (experimental)** preset, or write the entry yourself:

```toml
[[providers]]
name = "gemini-native"
kind = "gemini"
base_url = "https://generativelanguage.googleapis.com/v1beta"
api_key_env = "GEMINI_API_KEY"
models = ["gemini-3.8-flash"]
```

- Every request carries the whole conversation & `store` is false, so the transcript stays yours; Google keeps nothing of it.
- Thinking runs at the level the entry sets (`/effort`); the preset lists the levels each model documents. Thought summaries are streamed as reasoning, & the thought steps are sent back exactly as received, in order, on the next request.
- `temperature` & `top_p` are never sent: Google's reference page does not list them for this API.
- The preset lists only models whose own pages were read: `gemini-3.8-flash`, `gemini-4-argon`, `gemini-3.6-flash`, `gemini-3.5-flash-lite`, & `gemini-3.1-pro-preview`, all with a 1,048,576-token window, image & video input. Others work if you list them & say what they read.
- The older **Google Gemini** preset uses Google's OpenAI-compatible endpoint. That endpoint documents no video input.

### Watching video

Declare the models & how a file reaches them, as for any provider (see Letting a model watch a video file):

```toml
video_models = ["gemini-3.8-flash"]
video_protocol = "gemini_files"   # or "gemini_inline"
```

- `gemini_inline` puts the file in the request as base64. Google's page says "under 20MB total request size" while its table says 100 MB; the narrower reading is used, so the file is held to 15,000,000 bytes (the encoded request is a third larger). You can only lower it with `[tools] video_native_max_bytes`.
- `gemini_files` uploads the file with the Files API resumable protocol, waits until Google reports it `ACTIVE`, refers to it by its uri, & deletes it when the request ends. Google allows 2 GB per file & 20 GB per project & removes files after 48 hours on its own.
- MP4, WebM & MOV are sent natively on both protocols; any other container is sampled into frames. A file Google reports as `FAILED`, or in a state this build does not know, is not sent & the model is told `video.upload_failed`.
- A public YouTube address cannot be given to the model through `read_video`: the host does not fetch addresses, & handing one to the vendor is a separate setting.

### Cost

Reasonix prices Google's list rates per 1M tokens (https://ai.google.dev/gemini-api/docs/pricing, read 2026-10-17):

| Model | Input | Cached | Output (incl. thinking) |
|---|---|---|---|
| `gemini-3.8-flash`, `gemini-3.6-flash` | $0.75 | $0.075 | $3.75 |
| the same two from 2027-01-01 | $1.50 | $0.15 | $7.50 |
| `gemini-3.5-flash-lite` | $0.30 | $0.03 | $2.50 |
| `gemini-3.1-pro-preview` (up to 200k prompt tokens) | $2.00 | $0.20 | $12.00 |

`gemini-3.1-pro-preview` costs more above 200k prompt tokens ($4.00 / $0.40 / $18.00), which one rate card cannot say, so a long prompt reads low. `gemini-4-argon` shows no price on the page & is not priced. Storage for explicit context caching is not counted.

### Handing a video address to the model vendor

Some vendors read a video from a public address instead of a file. `read_video` can take `url` in place of `path`, but only when you turn this on in Settings (**Web access → Video addresses**, or `[tools] video_url_passthrough = true` in your user file; a project file cannot set it).

Turning it on is a confirmation of its own: the model can propose it, & you answer a card every time.

- The vendor visits the address itself; nothing is downloaded on your machine. Turn it on only if you accept that the vendor's servers open the address.
- Only an address you wrote in the conversation is handed over. An address the model found in a page, a file or a tool result, or made up, is refused (`video.url_not_from_user`), so a page's author cannot make the vendor visit an address of their choosing.
- The address must be `https`, with a public host name: no credentials, no IP address, no `localhost`, single-label or local-network name, & at most 2,048 characters (`video.url_invalid`).
- Zhipu GLM takes a public https address in a `video_url` part & no file ([docs.bigmodel.cn](https://docs.bigmodel.cn/cn/guide/models/vlm/glm-4.6v), read 2026-10-17). Declare it with `video_models = ["glm-4.6v"]` & `video_protocol = "zhipu_url"` on the entry; a local file is then read as frames.
- Gemini takes a public YouTube address as a video `uri` on `gemini_inline` & `gemini_files`; no other address is handed to it (`video.url_unsupported_model`).
- A reference restored from a stored or imported transcript is never sent: only an address checked in this process is.

---
owner: "@wyn-cmd"
backup: "@SivanCola"
status: active
reviewed: 2026-10-17
---

# Using sift-code from DeepSeek Harness

<a href="./ACP.md">ACP</a>
&nbsp;·&nbsp;
<a href="https://github.com/deepseek-ai/deepseek-harness/tree/main/packages/subagent/subagent-acp">DSH subagent-acp</a>
&nbsp;·&nbsp;
<a href="https://github.com/wyn-cmd/sift-code">sift-code</a>

## Purpose

DeepSeek Harness (`dsh`) can delegate a task to any Agent Client Protocol agent through its `subagent-acp` provider. sift-code speaks ACP with `sift-code acp`, so a Harness agent can hand work to sift-code as a subagent with no code on either side, only configuration.

This setup was verified for upstream Reasonix against `dsh` 0.2.1-rc.2 & `@deepseek-ai/dsh-subagent-acp` 0.2.1-rc.2. sift-code keeps the same `acp` command & protocol but has not been re-verified against `dsh`.

## Preconditions

1. sift-code MUST be installed on the machine that runs `dsh`, & its model provider MUST be set up there: run `sift-code setup` once.
2. `sift-code` MUST be reachable by the command you configure (an absolute path is the safest).
3. The provider key MUST live in the Reasonix home that sift-code reads (`<Reasonix home>/.env`, see [CONFIG_PATHS](./CONFIG_PATHS.md)). sift-code does not read provider keys from environment variables, so the `env` block of the Harness row cannot supply one.
4. The provider package version MUST equal the `dsh` version (`dsh --version`). Name it exactly: the `latest` tag points at an old `0.0.1-rc.1` & `next` may resolve to an older pre-release, & `dsh` refuses both as incompatible.

## Steps

1. Install the provider into the Harness profile you use:

```sh
dsh plugin --profile <profile> add @deepseek-ai/dsh-subagent-acp@<dsh version>
```

2. Add two rows to that profile's `cordis.patch.yml` (or `$DSH_HOME/cordis.patch.yml`):

```yaml
- insert:
    - id: subagent-acp
      name: '@deepseek-ai/dsh-subagent-acp'
      config:
        providerName: sift-code
        command: sift-code
        args: ['acp']
        permission: reject
    - id: tool-subagent-sift-code
      name: '@deepseek-ai/dsh-tool-subagent'
      config:
        provider: sift-code
        toolName: sift_code
        maxDepth: provider-managed
```

3. Start `dsh`. The model now has a `sift_code` tool that takes a `prompt`, a short `description` & an optional `cwd`.

`maxDepth: provider-managed` is required: the provider cannot enforce a depth cap in the child, & `dsh` refuses to load the tool row without it.

## Ready-made package

The same two rows ship as a Harness bundle in this repository, `integrations/dsh-plugin`, so steps 1, & 2 can be one command. It is not on npm; `pnpm` installs the subdirectory through its `path:` selector (see [pnpm package sources](https://pnpm.io/package-sources)):

```sh
dsh plugin --profile <profile> add github:wyn-cmd/sift-code#path:/integrations/dsh-plugin
```

The bundle pins `@deepseek-ai/dsh-subagent-acp` & `dsh` to the same version (`0.2.1-rc.2` today) & uses `permission: reject`. Change the policy in your own `cordis.patch.yml`, never in the package.

## After installing: switch it on

An installed plugin starts **off**. Open its page in the DSH Web UI & turn its switch on.

- The switch & both components (the provider & the `sift_code` tool) must read Running.
- Turning the switch on in a running `dsh web` is enough: the next new session has the `sift_code` tool (observed for upstream Reasonix on `dsh` 0.2.1-rc.2). Restart `dsh` only if it is still missing.
- While it is off the model has no `sift_code` tool & may run `sift-code -p` in its own shell instead.
- That looks like a delegation & is not one: there is no subagent, no `sift_code` tool call, & no permission policy applies.

## Configuration reference

| Key | Where | Meaning |
| --- | --- | --- |
| `command`, `args` | `subagent-acp` | What `dsh` spawns for every run. `['acp', '--model', '<name>']` selects the child model; `['acp', '--preset', 'delivery']` selects the execution setting. |
| `cwd` | `subagent-acp` | Child workspace. Omitted: the delegating session's working directory. |
| `permission` | `subagent-acp` | `reject` (default) or `allow`. See the next section. |
| `env` | `subagent-acp` | Extra child environment, layered over a credential-scrubbed copy of the parent's. Use it for `REASONIX_HOME` when the child should use a different home. |
| `maxDepth` | `tool-subagent` | MUST be `provider-managed`. |

## Permission policy

`dsh` never shows the child's permission cards to a person. The `permission` key answers every `session/request_permission` automatically:

| Policy | Effect on sift-code |
| --- | --- |
| `reject` | `dsh` answers `cancelled`. sift-code treats it as a refusal: the tool call fails with "blocked by permission policy", the model is told the call was declined, & the turn goes on. Writes & shell commands that need approval do not run. |
| `allow` | `dsh` selects the first `allow_once` or `allow_always` option of every request. Every approval card sift-code raises is accepted without a person looking at it. |

Choosing `allow` MUST be a deliberate decision to let the Harness agent, & whoever steers it, run whatever sift-code's tools can do in that workspace. It answers approval cards only; sift-code's sandbox is configured separately in sift-code.

1. Use `reject` for read-only research & review tasks.
2. Use `allow` only for a task you would approve wholesale, in a workspace you can discard or restore, & set `cwd` to that workspace.

## What the parent sees

| Event | Parent receives |
| --- | --- |
| Child answers | The child's final message text, as the closing message of a finished background subagent. |
| Child turn pauses as unverified (files written, no verification command ran) | The same final text, ending in a host-written `[paused] Not verified, …` line. The turn itself ends normally. |
| Child turn fails (model endpoint down, provider refusal) | A failed subagent with category `transport`. `dsh` does not put the child's error message into the parent model's view. |
| Parent cancels | The child is sent `session/cancel`, the turn ends as `cancelled`, & the process is reaped. |

## Limits

1. One fresh `sift-code acp` process per delegation; nothing from the parent conversation crosses, only the prompt text & the workspace path.
2. The child accepts no follow-up messages.
3. Only message text crosses back. The child's reasoning, tool traffic & plans stay in its own session.
4. `dsh` advertises no filesystem or terminal client capability, so sift-code reads & writes the workspace directly.
5. The child pays for its own context; its tokens do not enter the parent conversation.
6. An install without credentials fails `session/new` with the ACP "Authentication required" error (`-32000`), which `dsh` reports as a failed start.

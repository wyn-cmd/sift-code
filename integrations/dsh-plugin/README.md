---
owner: "@wyn-cmd"
backup: "@esengine"
status: active
reviewed: 2026-10-17
---

# dsh-plugin-sift-code

English | [中文](#中文)

[Website](https://github.com/wyn-cmd/sift-code) · [Documentation](../../docs/DSH.md) · [Source](../../README.md)

Use [sift-code](../../README.md) as a subagent in [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`dsh`). The package is configuration only: one patch layer that points Harness's `subagent-acp` provider at `sift-code acp` & exposes it to the model as a `sift_code` tool. It contains no code.

## Before you install

1. Install sift-code & run `sift-code setup` once on the same machine. sift-code reads its provider key from the Reasonix home, not from environment variables, so Harness cannot pass one.
2. Make sure `sift-code` is on the `PATH` of the process that runs `dsh`.

## Install

```sh
dsh plugin --profile <profile> add github:wyn-cmd/sift-code#path:/integrations/dsh-plugin
```

The package is not on npm; `pnpm` installs the `integrations/dsh-plugin` subdirectory of this repository (the `path:` selector, see [pnpm package sources](https://pnpm.io/package-sources)).

## After installing: switch it on

An installed plugin starts **off**. Open its page in the DSH Web UI & turn the switch on.

- The switch & both components must read Running. Turning it on in a running `dsh web` is enough: the next new session has the `sift_code` tool (observed for upstream Reasonix on `dsh` 0.2.1-rc.2; not yet re-verified with sift-code). Restart `dsh` only if it is still missing.
- While it is off the model may run `sift-code -p` in its own shell.
- That looks like a delegation & is not one: there is no subagent, & the permission policy below does not apply.

## What it changes

| Row | Effect |
| --- | --- |
| `subagent-acp-sift-code` | Spawns `sift-code acp` for each delegation; `permission: reject`. |
| `tool-subagent-sift-code` | Adds the `sift_code` tool (`prompt`, `description`, optional `cwd`); `maxDepth: provider-managed`, which the provider requires. |

## Permissions

- `permission: reject` is the default. Every approval card sift-code raises is declined, so the child can read & research but cannot write files or run commands that need approval.
- `permission: allow` makes Harness accept every card automatically. The delegated task can then do anything sift-code's tools can do in that workspace.
- Change the policy only in your own `cordis.patch.yml`, for a task & workspace you would approve wholesale.

Details, what the parent receives, & limits: [Using sift-code from DeepSeek Harness](../../docs/DSH.md).

## Versions

The provider version must equal your `dsh` version. This release pins `dsh` 0.2.1-rc.2.

---

## 中文

[官网](https://github.com/wyn-cmd/sift-code) · [文档](../../docs/DSH.md) · [源码](../../README.md)

把 [sift-code](https://github.com/wyn-cmd/sift-code) 作为子智能体接入 [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)（`dsh`）。本包只有配置，没有代码：一层补丁，让 Harness 的 `subagent-acp` 提供方去启动 `sift-code acp`，并以 `sift_code` 工具的形式暴露给模型。

**安装前**

1. 在同一台机器上安装 sift-code 并运行一次 `sift-code setup`。sift-code 只从 Reasonix 主目录读取模型密钥，不读环境变量，所以 Harness 无法替它传密钥。
2. 保证运行 `dsh` 的进程的 `PATH` 里有 `sift-code`。

**安装**

```sh
dsh plugin --profile <profile> add github:wyn-cmd/sift-code#path:/integrations/dsh-plugin
```

包不在 npm 上：`pnpm` 通过 `path:` 选择器安装本仓库的 `integrations/dsh-plugin` 子目录（见 [pnpm package sources](https://pnpm.io/package-sources)）。

**安装后：打开开关**

插件装好后默认是“关闭”的。到 DSH Web 界面的插件页打开它的开关。

- 开关和两个组件都显示 Running 才算生效。在运行中的 `dsh web` 里直接打开就够了，下一个新会话里就有 `sift_code` 工具（上游 Reasonix 在 `dsh` 0.2.1-rc.2 上实测，sift-code 尚未重新验证）；仍然没有再重启 `dsh`。
- 没打开时，模型可能改在自己的 shell 里直接运行 `sift-code -p`。
- 这看起来像委派，其实不是：没有子智能体，下面的权限策略也不起作用。

**权限**

- 默认 `permission: reject`：sift-code 弹出的每个审批卡都会被拒绝，子智能体只能读和调研，不能写文件或执行需要批准的命令。
- `permission: allow` 会让 Harness 自动同意所有审批卡，被委派的任务可以在该工作区里做 sift-code 工具能做的任何事。
- 只在你自己的 `cordis.patch.yml` 里，为你愿意整体放行的任务和工作区才改成 `allow`。

详细说明见 [Using sift-code from DeepSeek Harness](../../docs/DSH.md)。

**版本**：提供方版本必须与你的 `dsh` 版本一致，本版本固定为 `dsh` 0.2.1-rc.2。

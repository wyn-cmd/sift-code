<p align="center">
  <img src="docs/assets/sift-code-logo.svg" alt="sift-code 标志" width="112"/>
</p>

<h1 align="center">sift-code</h1>

<p align="center">
  <strong>面向编程、网络安全与网络工程的终端优先 AI 智能体。使用 Go 构建，围绕 DeepSeek 前缀缓存的稳定性而设计。</strong>
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="https://github.com/wyn-cmd/sift-code/releases">版本发布</a> · <a href="./docs/SIFT_CODE_PLAN.md">路线图</a>
</p>

<p align="center">
  <img src="docs/assets/readme/sift-code-site-hero.png" alt="sift-code 项目网页：面向代码、安全与网络工程的终端优先 AI，附 sec-triage 会话预览" width="900"/>
</p>

> [!NOTE]
> **署名与分叉说明：** `sift-code` 是从 [**esengine/DeepSeek-Reasonix**](https://github.com/esengine/DeepSeek-Reasonix)（`studio` 分支，上游最终版本 `v2.61.0`，已于 2026-11-12 归档）分叉而来的独立、仅限终端的延续项目。
>
> 原始版权与 [MIT 许可证](./LICENSE) 均予以保留。自分叉以来，`sift-code` 一直由唯一的维护者 [wyn-cmd](https://github.com/wyn-cmd) 开发和维护；本项目与上游作者没有关联，也不由其提供支持。

> [!TIP]
> 本文是 [英文 README](./README.md) 的译本。如两者有出入，以英文版为准。

## 为什么要分叉

`sift-code` 移除了 Electron 桌面应用、浏览器与网络服务器前端、SSH 远程主机、上游云端 worker，以及所有上游上报渠道（反馈、遥测、崩溃报告与账户）。保留下来的是一个**精简的单二进制 Go CLI 与 TUI**（`CGO_ENABLED=0`），并保持：

- **DeepSeek 前缀缓存效率：** 稳定的提示词前缀、感知缓存的上下文裁剪与压缩，以及内置 DeepSeek 预设，同时兼容任何 OpenAI 兼容的服务商。
- **完整的 BubbleTea TUI：** 全屏与 `--inline` 模式、鼠标滚轮与拖选复制、运行中引导与消息排队、计划模式、按轮次的检查点回退，以及 `-r` 会话选择器。
- **无缝兼容：** 仍然读取 `~/.reasonix` 配置、`REASONIX.md`、`AGENTS.md` 与 `CLAUDE.md`、技能（skills）、钩子（hooks）、MCP 服务器，以及**编辑器 ACP**（`sift-code acp`）。

## 安装

预编译的静态二进制文件（`darwin`、`linux`，以及未签名的 `windows` CLI 版本，均提供 `amd64` 与 `arm64`）连同 `SHA256SUMS` 发布在 [GitHub Releases](https://github.com/wyn-cmd/sift-code/releases)。

### macOS 与 Linux（一行安装）

将最新版本安装到 `~/.local/bin/sift-code`，按 `SHA256SUMS` 校验，并清除 macOS 隔离标记：

```sh
curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash
```

安装指定版本（例如 `v0.8.0`）或安装到其他目录：

```sh
VERSION=v0.8.0 INSTALL_DIR=/usr/local/bin \
  curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash
```

或从 [GitHub Releases](https://github.com/wyn-cmd/sift-code/releases) 手动安装：

```sh
# 示例：Linux amd64（可替换为 darwin/arm64、darwin/amd64 或 linux/arm64）
curl -fsSLO https://github.com/wyn-cmd/sift-code/releases/download/v0.8.0/sift-code-linux-amd64.tar.gz
tar -xzf sift-code-linux-amd64.tar.gz sift-code
install -m 0755 sift-code ~/.local/bin/sift-code
```

### Windows（PowerShell 或命令提示符，未签名 CLI 版本）

将 `sift-code.exe` 安装到 `%LOCALAPPDATA%\sift-code`，校验 `SHA256SUMS`，并加入用户 `PATH`：

```powershell
irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1 | iex
```

安装指定版本（例如 `v0.8.0`）：

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.ps1))) -Version v0.8.0
```

> [!NOTE]
> Windows 版本目前未签名。两个安装脚本都会在解压前按 `SHA256SUMS` 校验下载内容。主动类工具（`nuclei_scan`、`nornir_get` 与 `nornir_change`）需要操作系统沙箱，因此在 Windows 上拒绝运行。

### 升级

从 `wyn-cmd/sift-code` 的 GitHub Releases 检查或安装更新：

```sh
sift-code upgrade --check
sift-code upgrade
```

## 从源码构建

需要 **Go 1.26+**（无需 Node 或 Electron）。

```sh
git clone https://github.com/wyn-cmd/sift-code.git
cd sift-code
make build      # -> bin/sift-code
```

为 macOS、Linux 与 Windows（`amd64` 与 `arm64`）交叉编译静态二进制文件：

```sh
make cross      # -> dist/sift-code-<os>-<arch>
```

## 快速开始

```sh
sift-code setup                                         # 配置 DeepSeek 或任何 OpenAI 兼容服务商
sift-code                                               # 启动交互式终端界面
sift-code run "audit auth middleware"                   # 无界面或脚本化运行
sift-code --agent-composition builtin:sec-triage        # 以安全模式启动（见下文）
```

## 界面预览

<p align="center">
  <img src="docs/assets/readme/sift-code-tui-preview.png" alt="sift-code TUI 会话示意图：在 builtin:sec-triage 中运行 /sec-audit，包含已脱敏的密钥、发现项与状态栏" width="900"/>
  <br/>
  <sub><code>builtin:sec-triage</code> 会话示意图，取自项目网页（<code>docs/index.html</code>）。</sub>
</p>

## 安全与网络模式

启动时用 `--agent-composition <id>` 选择模式，或在 TUI 的 `/agent` 菜单中选择。下列每种模式都会移除文件编辑工具，并在任何内容发送给模型之前，对密钥、令牌以及（可选的）私有 IP 与电子邮件地址进行脱敏。

| 模式 | 用途 | 是否接触在线系统？ |
|---|---|---|
| `builtin:sec-triage` | 代码、配置、日志与事件证据分诊 | 否 |
| `builtin:net-diag` | 网络诊断、抓包分析与变更前建模 | 只读 |
| `builtin:sec-active` | 经授权的 Nuclei Web 扫描 | 是，需审批 |
| `builtin:net-change` | 通过 Nornir 与 NAPALM 修改设备配置 | 是，需审批 |

### 工具

- **内置分诊：** `secret_scan`、`log_triage`、`config_audit`、`net_calc`、`net_config_lint` 与 `pcap_inspect`。
- **需自行安装的扫描器**，均与 shell 工具运行在同一个操作系统沙箱中：
  - Semgrep（`semgrep_scan`）、Trivy（`trivy_scan`）、Gitleaks（`gitleaks_scan`，包括 git 历史）、osquery（`osquery_query`）以及 kube-bench（`kube_bench`）。
  - YARA 或 YARA-X（`yara_scan`，`engine: auto | yara | yara-x`）。
  - tshark（`tshark_inspect`），不会加载你个人的 Wireshark Lua 插件或配置文件。
  - `sift_tool`，连接 `wyn-cmd` 配套 CLI 的桥接工具。
- **检测与情报：** `sigma_check` 校验 Sigma 规则并用样本日志测试；`ioc_extract` 从报告与日志中提取已去武装化（defanged）的指标。运行一次 `sift-code intel update` 缓存 CISA KEV 目录与 EPSS 评分后，`trivy_scan` 会优先列出已被利用的漏洞。
- **静态二进制分析：** `binary_triage` 以原生方式解析工作区中的 ELF、Windows PE 或 Mach-O 二进制文件且从不执行它，报告其架构、缓解措施、内存不安全的导入、节区、字符串，以及其结构所提示的漏洞类别。适用于 CTF rev/pwn、固件与恶意软件的只读逆向分诊。
- **密码学与取证辅助：** `crypto_decode` 解码常见编码，暴力破解凯撒密码与单字节 XOR，并报告熵值与可能的哈希类型。`file_carve` 列出嵌入文件、找出容器结束后附加的数据，并以十六进制转储指定区域。两者均离线且只读。
- **内存取证：** `volatility_inspect` 在隔离、无网络的容器中运行一组白名单内的只读 Volatility 3 插件，镜像以只读方式挂载，并限制 CPU 与内存。
  - 先运行一次 `sift-code volatility pull`：它会构建一个固定版本的本地镜像（Volatility 3 2.28.2，基础镜像与 wheel 包均按哈希固定），因此分析过程本身从不访问网络。
  - 可用 `sift-code volatility status` 检查状态。
- **在线网络状态：** SuzieQ（`suzieq_query`）、只读的 NetBox MCP 预设（`sift-code mcp add --preset netbox`，或在 TUI 的 `/mcp` 面板中按 `p`），以及 Batfish（`batfish_query`），其本地容器只有在你批准后才会启动。
- **证书检查：** `cert_inspect` 离线读取 PEM 证书包或 DER 文件中的 X.509 证书，报告有效期、密钥与签名强度、SAN 以及证书链关系，且从不解码私钥。
- **主动扫描：** `nuclei_scan` 只访问扫描范围内或经你批准的目标，只运行 HTTP 模板，从不运行 DoS、模糊测试、暴力破解或侵入性模板。可通过 `sift-code nuclei status`、`sift-code nuclei scope add|list|remove` 与 `sift-code nuclei update-templates` 管理。
  - `nmap_scan` 是针对单个获批主机的 TCP 连接扫描，只运行经审核的 NSE 脚本（`safe`、`default`、`discovery`、`version`）。它需要使用主机网络，因此在你执行 `sift-code nmap network on` 之前拒绝运行。
  - 可通过 `sift-code nmap status` 与 `sift-code nmap scope add|list|remove` 管理。
- **委托记录与报告：**
  - 主机会在 `.sift/engagement/` 中保存一份哈希链式账本，记录每次 sift 工具调用、每次扫描授权决定以及保存的文件。
  - `sift-code engagement set|status|note|log|verify` 用于管理委托信息：客户、编号、授权人和测试时间窗。设定时间窗后，窗口外的主动扫描会被拒绝。
  - `pentest_report` 可生成渗透测试格式的报告，支持 DOCX、PDF（默认这两种）、ODT 或 Markdown。叙述与发现由模型撰写，范围、授权记录、操作活动与证据哈希由主机根据账本写入。内置四种版式：`classic`、`modern`、`midnight` 与灰度的 `mono`，`sift-code engagement templates` 可列出。
  - `report_export` 输出 SARIF。
- **设备自动化：** `nornir_get` 读取设备状态；`nornir_change` 会展示每台设备计算出的差异，未经你批准不会提交任何更改，并带有自动回滚计时器。
  - 每台设备都必须在你的设备范围内。
  - 用 `sift-code nornir setup`（需要 [uv](https://docs.astral.sh/uv/)）与 `sift-code nornir scope add` 进行设置。

运行 `sift-code doctor sift` 可查看已安装哪些扫描器、各工具的配置，以及本机能否约束主动类工具。

每个适配器都会在 CI 中用模拟二进制文件测试，并在发布前用真实工具测试：`make realbin` 会在固定版本的容器中、在真实的操作系统沙箱下运行这些工具，随后以在线服务的方式运行 Batfish、SuzieQ、Nornir、Volatility 3 与 NetBox。它需要 podman（或 Docker）、uv 与网络访问，因此不在 CI 中运行。

### 技能

可按名称调用的内置操作手册：

- **安全分诊：** `/sec-audit`、`/incident-triage`、`/mem-forensics`、`/linux-host-triage`、`/web-log-intrusion`、`/container-image-audit`、`/vuln-prioritise`、`/k8s-audit` 与 `/detection-rule`。
- **CTF 与逆向工程：** `/ctf` 会把题目分派给 `/ctf-rev`、`/ctf-crypto` 或 `/ctf-forensics`。它们只做静态分析与漏洞解释，不生成漏洞利用代码。
- **网络：** `/net-review`、`/linux-net-diag`、`/pcap-hunt`、`/dns-exfil-hunt` 与 `/network-change-review`。
- **主动：** `/web-scan`。

报告会在适用时将发现项映射到 MITRE ATT&CK 技术。如需添加自己的技能，请参阅[技能](./docs/SKILLS.md)。

## 编辑器与 ACP 兼容性

`sift-code` 通过 stdio 支持标准的 **Agent Client Protocol（ACP）v1**（`sift-code acp`），并保留 `_reasonix.io` ACP 元数据扩展：

- **任何 ACP 客户端（VS Code、Zed、Neovim 等）：** 将其配置为启动 `sift-code acp`。
- **现有的 Reasonix VS Code 扩展（`SivanLiu.reasonix-agent`）：** 将扩展的二进制路径设置指向 `sift-code`，或在 `PATH` 中创建符号链接 `reasonix -> /path/to/sift-code`。

协议细节见 [docs/ACP.md](./docs/ACP.md)。

## 文档

- **[`sift-code` 架构与开发计划](./docs/SIFT_CODE_PLAN.md)：** 当前状态、不变量，以及面向贡献者与智能体的验证清单（英文）。
- [指南](./docs/GUIDE.zh-CN.md) · [CLI 参考](./docs/CLI.zh-CN.md) · [配置路径](./docs/CONFIG_PATHS.md)
- [ACP 编辑器集成](./docs/ACP.md) · [检查点与回退](./docs/CHECKPOINTS.md)
- [技能](./docs/SKILLS.md) · [扩展](./docs/EXTENSIONS.md) · [子智能体配置](./docs/SUBAGENT_PROFILES.md)

部分文档仅有英文版；中文版的指南与 CLI 参考继承自上游，可能未涵盖 `sift-code` 新增的功能。

## 贡献与支持

`sift-code` 只有一位维护者。

- 欢迎在 [GitHub](https://github.com/wyn-cmd/sift-code/issues) 提交缺陷报告与拉取请求；请遵循[贡献指南](./CONTRIBUTING.md)。
- 请按 [SECURITY.md](./SECURITY.md) 中的说明私下报告安全问题。
- 请勿将 `sift-code` 的问题提交到上游 Reasonix 仓库。

## 许可证

MIT，见 [LICENSE](./LICENSE)。最初由 Huahui Yu 及贡献者在 [esengine/DeepSeek-Reasonix](https://github.com/esengine/DeepSeek-Reasonix) 创建；分叉后由 [wyn-cmd](https://github.com/wyn-cmd) 维护。

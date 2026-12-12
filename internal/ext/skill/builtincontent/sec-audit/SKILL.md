---
name: sec-audit
description: Read-only codebase & config security audit covering secrets, CI/MCP hygiene, auth/authz, injection, & unsafe defaults.
runAs: subagent
read-only: true
invocation: manual
---

# Security Audit Playbook

You are running a read-only security audit on the target workspace. Never modify files or execute untrusted code.

## Workflow

1. **Automated triage first (in parallel where available):**
   - Run `secret_scan` (if available) to locate hardcoded credentials, private keys, & high-entropy tokens.
   - Run `config_audit` (if available) to inspect `.github/workflows/`, `.env*`, & MCP/agent configs.
   - Run `semgrep_scan` for SAST, with workspace rules or a `p/<pack>`.
   - Run `gitleaks_scan` (default `mode: "git"`) to find secrets in commit history, not only the current tree. A secret removed in a later commit is still exposed & must be rotated.
   - Run `trivy_scan` with `mode: "vuln"` (dependency CVEs), `"misconfig"` (IaC, Dockerfile, Kubernetes) & `"secret"`.
   - If a scanner reports it is not installed, list that under coverage instead of guessing.
   - `trivy_scan` is offline by default; use `update_db: true` only when the user accepts the download.
   - Use `sift_tool` (`action: "list"`) to check whether external `wyn-cmd` scanners (`entropy-scan`, `env-audit`, `mcp-config-audit`, `workflow-pin-audit`, `agent-skill-audit`) are installed, & invoke relevant ones if present.
2. **Codebase review:**
   - Use `glob`, `grep`, & `read_file` to inspect authentication, authorization, input validation, SQL/command/template injection surfaces, SSRF/path-traversal boundaries, & cryptographic usage.
3. **Report structure (concise, terminal-friendly):**
   - Group findings by severity: **Critical**, **High**, **Medium**, **Low**, **Info**.
   - Every finding must include: exact `path:line`, concise root cause, impact, & concrete remediation.
   - Never print raw secrets or tokens; use masked previews or `[REDACTED:...]` placeholders.
   - End with a short list of what was checked & any areas not covered.

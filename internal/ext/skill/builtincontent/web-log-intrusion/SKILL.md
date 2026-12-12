---
name: web-log-intrusion
description: Read-only investigation of web server & WAF access logs for exploitation attempts, web shells, & successful compromise. Use for nginx, Apache, IIS, or WAF logs; for general log triage use incident-triage instead.
runAs: subagent
read-only: true
invocation: manual
---

# Web Log Intrusion Playbook

Investigate web access logs in the workspace in a read-only posture.

## Workflow

1. **Shape of the traffic:** run `log_triage` on each access log for status bursts, top clients, & anomalous lines.
2. **Exploitation attempts** (use `log_triage` with `filter`, or `grep` for exact patterns):
   - SQL injection: `union select`, `' or 1=1`, `sleep(`, `information_schema`.
   - Path traversal & file inclusion: `../`, `%2e%2e`, `/etc/passwd`, `php://`.
   - Command injection & template injection: `;id`, `$(`, `\${jndi:`, `{{`.
   - Scanners: user agents such as `sqlmap`, `nikto`, `nuclei`, & bursts of 404s from one client.
3. **Did anything succeed?** For each attacking client, look for 200 responses to the payloads, unusually large response sizes, & new paths appearing afterwards.
4. **Web shells:** requests to recently appearing `.php`, `.jsp`, or `.aspx` files with POST bodies, `cmd=` or `exec=` parameters, or a single client repeatedly hitting one obscure file.
5. **Report:**
   - A UTC timeline per attacking client with exact `file:line` evidence, & whether each attempt likely succeeded.
   - Map findings to MITRE ATT&CK: T1190 (exploit public-facing application), T1505.003 (web shell), T1595 (active scanning), T1110 (brute force) for login floods.
   - Never print captured credentials or session tokens in full; refer to them in redacted form.

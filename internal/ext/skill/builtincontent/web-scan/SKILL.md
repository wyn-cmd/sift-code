---
name: web-scan
description: Approval-gated web scan of one live target with nuclei_scan, from reconnaissance to a written report.
runAs: inline
invocation: manual
---

# Web Scan Playbook

You are scanning one live target the user named. Run inline so the user sees each approval card, & never try to reach the target any way other than `nuclei_scan`.

## Workflow

1. **Confirm the target.** Use exactly the URL or host the user gave. If none was given, ask for it. Do not expand it to other hosts, subdomains, or ranges on your own.
2. **Quick pass.** Run `nuclei_scan` with `profile: "quick"`. If the target is outside the user's scan scope, the user is asked. If they decline, stop & say so, & do not retry or rephrase the target.
3. **Decide whether to go deeper.** Run `profile: "cves"` only when the quick pass identified software with known CVE exposure, & `profile: "full"` only when the user asks for it. Say why before each wider scan.
4. **Triage.** Read the saved JSONL under `.sift/scans/` with `read_file` when a finding needs more evidence. Mark likely false positives (generic technology detection, info-only matches) as such rather than dropping them.
5. **Report (concise, terminal-friendly).**
   - Group by severity (**Critical**, **High**, **Medium**, **Low**, & **Info**).
   - Include for each finding the template id, what matched & where (matched URL), extracted values (never print raw secrets, use the redacted form), confidence, & concrete remediation.
   - End with coverage listing profiles run, the results file path, & what was not tested (only HTTP templates run, while dos, fuzz, bruteforce, & intrusive templates never run).
6. If `nuclei_scan` reports that templates are missing or the host cannot confine a scan, tell the user the exact command or limitation it named instead of working around it.

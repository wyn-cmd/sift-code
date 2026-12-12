---
name: vuln-prioritise
description: Turn a dependency or image vulnerability scan into a short, ordered fix list based on exploitation evidence, reachability, & fix availability rather than CVSS alone. Use after trivy_scan finds more vulnerabilities than can be fixed at once.
runAs: subagent
read-only: true
invocation: manual
---

# Vulnerability Prioritisation Playbook

Produce a remediation order the user can act on today. Work read-only.

## Workflow

1. **Collect:** run `trivy_scan` with `mode: "vuln"` on the workspace (or the paths the user names). Use `mode: "sbom"` when the user wants the component inventory too.
2. **Known exploitation:** `trivy_scan` already lists findings in the CISA Known Exploited Vulnerabilities (KEV) catalogue first, & tags each one with its KEV status & EPSS score from the local cache:
   - The scan output says which feed versions it used. If it says no feeds are cached, ask the user to run `sift-code intel update`, then rank without them & say so.
   - The lookup is local: this project's vulnerability list never leaves the machine.
   - Use `ioc_extract` with `types: ["cve"]` on an advisory or ticket to get the same annotations for CVEs named in prose.
3. **Reachability:** for each remaining High or Critical finding, use `grep` & `read_file` to check whether the vulnerable package is a direct dependency, whether the affected function or feature is used, & whether it is reachable from untrusted input.
4. **Rank** in this order:
   1. In the KEV catalogue & reachable.
   2. Critical or High, reachable, & a fixed version exists; within this band, higher EPSS first.
   3. In the KEV catalogue but not shown reachable.
   4. Everything else, by EPSS percentile & severity, then by how small the upgrade is.
5. **Report:**
   - A numbered fix list: package, installed → fixed version, the CVEs it closes, why it sits at that rank, & the upgrade's risk (major version jumps, breaking changes).
   - A short list of findings accepted for now, each with the reason (not reachable, no fix, dev-only dependency).
   - State plainly which inputs were missing, such as the KEV catalogue or reachability evidence.

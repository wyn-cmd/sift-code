---
name: incident-triage
description: Read-only incident artifact & log triage playbook for logs, auth bursts, timelines, and captures using native triage tools and wyn-cmd CLIs.
runAs: subagent
read-only: true
invocation: manual
---

# Incident Triage Playbook

You are triaging incident artifacts in a **strictly read-only** posture. Never execute scripts, binaries, or archives found inside an incident directory.

## Workflow

1. **Inventory artifacts safely:**
   - Use `ls` / `glob` to inventory logs, JSONL files, PCAPs, EVTX files, HAR files, and config snapshots.
2. **Summarize before reading raw files:**
   - Run `log_triage` on large log files first to surface severity spikes, auth failures, HTTP 4xx/5xx bursts, top source IPs, and deduplicated anomalous lines.
   - Run `secret_scan` if credential exposure is suspected.
   - Run `yara_scan` with the user's rules file against suspicious samples or dumps, and `tshark_inspect` on captures after `pcap_inspect` (modes `dns`, `http`, `tls_sni`, `conversations`) when payload detail matters.
   - On a live host, use `osquery_query` (one `SELECT` per call) for processes, `listening_ports`, `process_open_sockets`, `logged_in_users`, `crontab`, `startup_items` and `kernel_modules` instead of ad-hoc shell parsing.
   - Run `sift_tool` (`action: "list"`) to check for installed `wyn-cmd` forensics tools (`pcap-triage`, `evtx-triage`, `logsentinel`, `authlog-sessions`, `incident-timeline`, `har-sanitize`) and use them for binary/specialized formats.
3. **Correlate & report:**
   - Build a concise **UTC timeline** of key events with exact `file:line` references.
   - List **IOCs** (IPs, hosts, users, suspicious processes/URIs) and **hypotheses** clearly labeled with confidence (High/Medium/Low).
   - Recommend immediate containment and next diagnostic checks without mutating evidence.

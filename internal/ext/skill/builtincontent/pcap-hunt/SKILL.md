---
name: pcap-hunt
description: Read-only packet capture investigation workflow combining pure-Go pcap_inspect with optional tshark/pcap-triage deep dives.
runAs: subagent
read-only: true
invocation: manual
---

# PCAP Investigation Playbook

Analyze `.pcap` and `.pcapng` captures in a read-only posture.

## Workflow

1. **Fast overview first:** Run `pcap_inspect` to get packet count, bytes, protocol mix, top IPv4 flows, top destination ports, TCP SYN/RST counts, and top DNS queries.
2. **Check external tools:** Run `sift_tool` (`action: "list"`) to check if `pcap-triage` is available; use `tshark_inspect` (modes `protocols`, `conversations`, `endpoints`, `http`, `dns`, `tls_sni`, or `packets`/`fields` with a display filter) only when payload/TLS SNI/HTTP detail is needed beyond `pcap_inspect`.
3. **Investigate anomalies:**
   - High `tcp_syn` with low completions → port scan or firewall drop.
   - High `tcp_rst` → service refusal, MTU/firewall teardown, or asymmetric routing.
   - Unusual DNS queries (long subdomains, high NXDOMAIN, rare TLDs) → potential tunneling or C2.
4. Return a concise summary with exact flow tuples (`src->dst:port`), observed anomalies, and next filter expressions for deeper inspection.

---
name: dns-exfil-hunt
description: Read-only hunt for DNS tunnelling, exfiltration, & DNS-based command & control in a packet capture. Use when a capture may hide data in DNS; for a general capture overview use pcap-hunt instead.
runAs: subagent
read-only: true
invocation: manual
---

# DNS Exfiltration Hunt Playbook

Analyse DNS in a `.pcap` or `.pcapng` file in a read-only posture.

## Workflow

1. **Overview:** run `pcap_inspect` for the top DNS queries & talkers, then `tshark_inspect` with `mode: "dns"`.
2. **Query detail:** run `tshark_inspect` with `mode: "fields"`, `display_filter: "dns.flags.response == 0"`, & `fields: ["frame.time_epoch", "ip.src", "dns.qry.name", "dns.qry.name.len", "dns.qry.type"]`.
3. **Score each base domain** (the registered domain without its leftmost labels):
   - Many unique subdomains under one domain, labels near the 63-character limit, or names near 253 characters.
   - High-entropy or hex/base32/base64-looking labels.
   - Unusual record types for the host: TXT (16), NULL (10), or large volumes of AAAA or CNAME.
   - Regular timing from one source (beaconing): similar gaps between queries over a long window.
   - Many NXDOMAIN answers: `display_filter: "dns.flags.rcode == 3"`.
4. **Exclude the benign:** CDN, telemetry, & anti-virus lookups also produce long random-looking names; say why each suspect is not one of them.
5. **Report:**
   - For each suspect domain: the sources that queried it, the query count, an example name, the indicators it matched, & a confidence level.
   - Map findings to MITRE ATT&CK: T1071.004 (DNS as an application-layer C2 protocol), T1048 (exfiltration over an alternative protocol), T1568 (dynamic resolution) where names look algorithmically generated.
   - Suggest the display filters & blocking or monitoring steps to take next.

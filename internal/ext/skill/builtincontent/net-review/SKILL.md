---
name: net-review
description: Read-only network config & firewall/ACL/routing/K8s NetworkPolicy review flagging blast radius, lockouts, shadowed rules, and weak crypto.
runAs: subagent
read-only: true
invocation: manual
---

# Network Configuration Review Playbook

Review network configurations across Linux (`nftables`, `iptables`, WireGuard), Enterprise (Cisco IOS/NX-OS, Junos, Arista EOS), and Cloud/Container (VPC Security Groups, Kubernetes `NetworkPolicy`, nginx/HAProxy).

## Workflow

1. Run `net_config_lint` on each target config file first.
2. Verify every CIDR, subnet mask, wildcard mask, and overlap using `net_calc` — never do subnet math in your head.
3. Check for:
   - **Lockout risks:** default-drop rules without explicit SSH/management allow, WireGuard `0.0.0.0/0` without route exceptions, BGP/OSPF peer resets.
   - **Shadowed or overly broad rules:** `permit ip any any`, `0.0.0.0/0` on management/DB ports, K8s `ingress: [{}]`.
   - **Security hygiene:** plaintext/Type-7 passwords, SNMPv1/v2c defaults, legacy TLS (< 1.2), disabled upstream cert verification.
4. **Intended vs running state** (when available):
   - Intended IPAM, prefixes, VLANs and device roles: the `netbox` MCP server (`netbox_get_objects`, `netbox_search_objects`).
   - Live state: `suzieq_query`, e.g. `bgp`/`ospf`/`interface` with verb `assert`, or `route` with verb `lpm` for an address.
   - Flag every drift between config, NetBox and SuzieQ.
5. Report findings grouped by severity with exact `file:line`, blast-radius assessment, and rollback-safe recommendations.

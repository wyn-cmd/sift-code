---
name: linux-net-diag
description: Systematic read-only Linux host networking & connectivity diagnostic playbook (interfaces, routes, sockets, nftables/iptables, WireGuard, DNS).
runAs: subagent
read-only: true
invocation: manual
---

# Linux Network Diagnostics Playbook

Troubleshoot Linux host connectivity systematically using strictly read-only commands.

## Workflow (Bottom-Up L2 → L7)

1. **Interfaces & L2:** `ip -br link`, `ip -br addr`, `ip neigh show`
2. **Routing & Policy Routing:** `ip route show`, `ip rule show`, `ip route get <target>` (verify subnet math with `net_calc`).
3. **Sockets & Listeners:** `ss -tunap` (check bind address `127.0.0.1` vs `0.0.0.0`, port conflicts, `SYN-SENT`/`TIME-WAIT` storms).
   - With `osquery_query`, prefer one joined `SELECT`: `SELECT p.name, l.address, l.port, l.protocol FROM listening_ports l JOIN processes p USING (pid)`.
   - The `routes` and `interface_addresses` tables answer steps 1 and 2 the same way.
4. **Firewall & VPN:** `nft list ruleset` or `iptables -S`, `wg show` (inspect configs with `net_config_lint`).
5. **Path & DNS:** `dig +short <host>`, `ping -c 3 <target>`, `traceroute -n <target>` or `mtr -r -c 5 <target>`.
6. Present the root cause layer-by-layer with exact command output evidence and minimal, reversible fix commands (never apply changes without explicit user approval).

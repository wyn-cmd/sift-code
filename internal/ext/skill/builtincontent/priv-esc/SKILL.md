---
name: priv-esc
description: Read-only privilege escalation & post-exploitation audit for authorised Linux & Windows hosts or triage dumps. Identifies SUID/capabilities, sudo/service/ACL misconfigurations, token privileges, & exposed credentials with concrete fixes.
runAs: subagent
read-only: true
invocation: manual
---

# Privilege Escalation & Post-Exploitation Review Playbook

Audit a host or exported enumeration output for privilege-escalation paths in a read-only posture. Never alter system binaries, deploy persistence, or exploit a path without explicit user direction and authorisation.

## Boundary

- Focus on identifying, proving reachability from evidence, and remediating escalation paths on Linux, Windows, and containerised hosts.
- For Active Directory / BloodHound / GPO / ADCS domain escalation, hand off to `/ad-review`.
- For post-compromise persistence and intrusion hunting on a live Linux host, pair with `/linux-host-triage`.

## Workflow

### 1. Gather Baseline Context
- Identify OS/kernel version, architecture, current user, groups (`id`, `whoami /all`), and whether the host is inside a container, VM, or cloud instance.
- If `osquery_query` is available on a live host, run focused read-only queries (one `SELECT` per call):
  - Users and privileged accounts: `SELECT username, uid, gid, shell FROM users WHERE uid = 0 OR shell NOT LIKE '%nologin'`
  - SUID/SGID binaries: `SELECT path, username, permissions FROM suid_bin`
  - Scheduled jobs: `SELECT command, path FROM crontab`
  - Local listeners: `SELECT p.pid, p.name, p.path, l.address, l.port FROM listening_ports l JOIN processes p USING (pid)`
- If reviewing captured enumeration outputs (`linpeas`, `winpeas`, `sudo -l`, `getcap`, `sc qc`, `accesschk`), read the workspace files with `read_file` / `grep` and run `secret_scan` to spot hardcoded credentials without printing raw secrets.

### 2. Linux Escalation Checklist
Check each vector against observed file permissions, group memberships, and service configs:
- **Sudo & groups:** `sudo -l` rules (`NOPASSWD`, wildcard arguments, `LD_PRELOAD`/`ENV_KEEP`, GTFOBins binaries) and privileged groups (`docker`, `lxd`, `adm`, `disk`, `shadow`, `wheel`).
- **SUID / SGID & Linux capabilities:** non-standard SUID binaries outside `/usr/bin`, `/usr/sbin`, `/usr/lib`, and `getcap -r /` capabilities (`cap_setuid`, `cap_dac_override`, `cap_net_admin`, `cap_sys_admin`).
- **Writable execution paths & services:** writable systemd unit files, cron scripts, init scripts, `PATH` directories, or shared library / RPATH locations loaded by root processes.
- **Sockets, mounts & containers:** exposed Docker/containerd/kubelet sockets, `no_root_squash` NFS exports, privileged container flags (`CAP_SYS_ADMIN`, hostPID/hostPath mounts), or readable cloud/service token files.
- **Internal services & credentials:** localhost-only admin ports, `.env`/config/backup files, SSH keys, shell history, or DB credentials reused by privileged accounts.

### 3. Windows Escalation Checklist
- **Token privileges:** `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, or `SeTakeOwnershipPrivilege`.
- **Services & scheduled tasks:** unquoted service paths with spaces in writable directories, modifiable service binaries or registry keys (`HKLM\SYSTEM\CurrentControlSet\Services\...`), and weak service DACLs.
- **Registry, installers & credentials:** `AlwaysInstallElevated`, AutoLogon registry values, unattended install files, SAM/SYSTEM backups, DPAPI secrets, or PowerShell history.
- **Local network & domain handoff:** internal listeners and local admin reuse; pivot to `/ad-review` if domain-joined.

### 4. Validate & Chain Evidence
- Use `/finding-methodology` before grading severity: separate confirmed misconfigurations (`fact`) from version-dependent kernel/CVE exposure (`hypothesis`).
- Check preconditions before claiming a path (e.g., whether `LD_PRELOAD` is preserved in `sudo`, whether a directory in an unquoted service path is actually writable by the current principal).

### 5. Report & Remediation
- Rank paths by **Impact**, **Reachability**, and **Confidence** with exact evidence (`path:line`, query output, or permission string).
- Provide concrete fixes for every finding: strip unnecessary SUID/capabilities, quote service paths and tighten service/unit ACLs, remove `NOPASSWD` wildcard sudo rules, isolate root sockets, and rotate exposed credentials.

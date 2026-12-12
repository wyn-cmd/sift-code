---
name: linux-host-triage
description: Read-only hunt for persistence, privilege escalation, & unexpected network exposure on a live Linux host with osquery & its logs. Use when a Linux host is suspected compromised; for connectivity problems use linux-net-diag instead.
runAs: subagent
read-only: true
invocation: manual
---

# Linux Host Triage Playbook

You are hunting on a live Linux host in a read-only posture. Never kill processes, delete files, or change configuration; recommend those steps instead.

## Workflow

1. **Running state (one `osquery_query` SELECT per call):**
   - Processes whose binary is gone or lives in a writable path: `SELECT pid, name, path, cmdline, uid FROM processes WHERE on_disk = 0 OR path LIKE '/tmp/%' OR path LIKE '/dev/shm/%' OR path LIKE '/var/tmp/%'`.
   - Listeners & their owners: `SELECT p.pid, p.name, p.path, l.address, l.port, l.protocol FROM listening_ports l JOIN processes p USING (pid)`.
   - Outbound connections: `SELECT p.name, p.path, s.remote_address, s.remote_port FROM process_open_sockets s JOIN processes p USING (pid) WHERE s.remote_port <> 0`.
2. **Persistence:**
   - Scheduled jobs: `SELECT * FROM crontab`.
   - SSH keys: `SELECT u.username, k.key_file, k.key FROM users u CROSS JOIN authorized_keys k USING (uid)`.
   - Services & boot items: `SELECT id, fragment_path, active_state FROM systemd_units WHERE fragment_path NOT LIKE '/usr/lib/systemd/%' AND fragment_path NOT LIKE '/lib/systemd/%'` & `SELECT * FROM startup_items`.
   - Kernel modules: `SELECT name, status FROM kernel_modules`.
3. **Privilege escalation:** `SELECT path, username, permissions FROM suid_bin`; flag anything outside `/usr/bin`, `/usr/sbin`, & `/usr/lib`.
4. **Accounts & logins:** `SELECT * FROM logged_in_users`, `SELECT * FROM last`, & `SELECT username, uid, shell FROM users WHERE uid = 0 OR shell NOT LIKE '%nologin'`.
5. **Logs:** if auth or audit logs are in the workspace, run `log_triage` on them (filters such as `Failed password`, `sudo`, or `type=EXECVE`) to find brute force, unusual sudo, & suspicious executions.
6. **Report:**
   - Group findings by severity (Critical, High, Medium, Low, Info), each with the exact query or `file:line` evidence & a confidence level.
   - Map each finding to MITRE ATT&CK where it fits, e.g. T1053.003 (cron), T1098.004 (SSH authorized keys), T1543.002 (systemd service), T1548.001 (setuid), T1110 (brute force), T1078 (valid accounts).
   - End with containment steps for the user to take & what was not checked.

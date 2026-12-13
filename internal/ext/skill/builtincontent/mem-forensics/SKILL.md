---
name: mem-forensics
description: Read-only memory dump triage playbook using volatility_inspect inside an isolated, networkless container. Enumerates OS metadata, processes, command lines, network sockets, injected code, & persistence artifacts without modifying the image.
runAs: subagent
read-only: true
invocation: manual
---

# Memory Forensics Playbook

You are triaging a memory image in a **strictly read-only** posture. Every call to `volatility_inspect` runs offline inside a networkless container with a read-only image mount & bounded CPU, memory, & output.

## Workflow

1. **Identify the OS & symbol support first**
   - Run `volatility_inspect` with `banners.Banners` or `windows.info` to confirm the OS family, kernel build, & architecture.
   - If the container image is missing locally, stop & tell the user to run `sift-code volatility pull`. If Linux or macOS symbols are missing, mention `[sift.volatility] symbols_dir`.
2. **Enumerate processes & execution context**
   - On Windows, run `windows.pstree` & `windows.psscan` (to spot unlinked processes), then `windows.cmdline` & `windows.envars` for suspicious PIDs.
   - On Linux, run `linux.pstree`, `linux.psscan`, & `linux.bash`, then `linux.envars` or `linux.proc` for suspicious PIDs.
   - On macOS, run `mac.pstree` & `mac.bash`.
3. **Check network & code injection**
   - On Windows, run `windows.netscan` (or `windows.netstat`), `windows.malfind`, `windows.dlllist`, `windows.ldrmodules`, & `windows.handles` narrowed with `pid` or `filter`.
   - On Linux, run `linux.sockstat`, `linux.lsof`, `linux.malfind`, `linux.elfs`, `linux.lsmod`, & `linux.hidden_modules`.
   - On macOS, run `mac.netstat`, `mac.lsof`, `mac.malfind`, & `mac.lsmod`.
4. **Check persistence & kernel integrity**
   - On Windows, run `windows.svcscan`, `windows.scheduled_tasks`, `windows.modules`, `windows.ssdt`, & `windows.registry.printkey` for Run keys.
   - On Linux & macOS, run `linux.check_syscall` / `linux.check_modules` or `mac.check_syscall`.
5. **Correlate & extract indicators**
   - Pair suspicious PIDs, command lines, & remote endpoints with `ioc_extract` so every reported IP, domain, URL, & hash is defanged.

## Report

- **Image & OS profile** with the plugin that confirmed it.
- **Suspicious processes & lineage** (PID, PPID, name, command line, & why it stands out).
- **Network & injection findings** (remote endpoints, listening sockets, unbacked RWX regions, or unlinked modules).
- **Defanged IOCs** & recommended next triage or containment steps without modifying the evidence.

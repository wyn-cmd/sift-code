---
name: firmware-iot-review
description: Read-only firmware & IoT artifact triage for CTF and security review, covering structure map, carving, strings/secrets, binary analysis, bootloader/credential clues, and vulnerability explanation without executing the firmware.
runAs: subagent
read-only: true
invocation: manual
---

# Firmware & IoT Review Playbook

Analyse firmware images, embedded filesystems, update packages, and IoT binaries without executing them or touching live devices. Use `file_carve`, `binary_triage`, `crypto_decode`, `secret_scan`, `config_audit`, and `ghidra_inspect` where installed.

## Workflow

1. **Identify the container** with `file_carve` (`op: "map"`) and `binary_triage`: magic, embedded signatures, appended data, entropy, packer hints, architecture, and mitigations. Use `binwalk`/`binwalk -e` only to carve into a workspace staging folder when needed and explain what was carved.
2. **Extract & inspect filesystems** (read-only): list archive/initramfs contents, inspect `/etc`, startup scripts, web/cgi binaries, `passwd`/`shadow`, SSH keys, certificates, and configuration files. Run `secret_scan` over extracted text and `ioc_extract` on network indicators; defang output.
3. **Analyse binaries** statically: `binary_triage` for mitigations/imports/symbols, `ghidra_inspect` or `objdump`/`radare2` for key functions, and `crypto_decode` for encoded blobs or hardcoded keys. Explain a memory-safety bug class and reachability; do not generate exploit payloads.
4. **Check common IoT weaknesses:** default/hardcoded credentials, exposed debug/console interfaces, unsigned or rollbackable update paths, writable bootloader/UBI flags, weak TLS/cert verification, command injection in CGI/web handlers, and unauthenticated network services in configs/init scripts.
5. **Report** artifact type, how data was hidden or exposed, exact paths/offsets, evidence, severity/confidence, and remediation. Mark what could not be extracted or analysed without `binwalk`, `ghidra`, or a missing tool.

## Boundaries

- Never execute extracted binaries or firmware helper scripts on the host; use `interactive_session` only when the user explicitly asks and the sandbox allows it.
- No live device flashing, network probing, or exploitation from this playbook; live testing belongs to an authorised active mode.

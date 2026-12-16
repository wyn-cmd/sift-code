---
name: ghidra
description: Headless Ghidra static analysis with ghidra_inspect for a workspace binary. Reports a program overview, function & symbol list, decompiled C for one function, & incoming cross-references. Use after binary_triage when Ghidra is installed. Read-only static analysis, no exploit generation.
runAs: subagent
read-only: true
invocation: manual
---

# Ghidra Headless Analysis Playbook

Use Ghidra's `analyzeHeadless` through `ghidra_inspect` when you have a workspace binary and need deeper static analysis than `binary_triage` or `objdump` gives: symbol recovery, function boundaries, decompiled C, & call cross-references.

## Prerequisites

1. Check `sift-code doctor sift`: the `ghidra:` line reports the resolved `analyzeHeadless` path.
2. If it says not found, Ghidra is not configured: set `GHIDRA_INSTALL_DIR` (its path contains `support/analyzeHeadless`) or put `analyzeHeadless` on `PATH`. Say it is missing & fall back to `objdump`, `radare2`, or `interactive_session`; never install Ghidra silently.
3. Everything runs offline under the OS sandbox in a fresh temporary project; the tool is read-only & never executes the binary.

## Workflow

1. **Fast triage first:** run `binary_triage` for format, mitigations, imports, packer/entropy signals, strings, & ROP candidates. Also check `packer/entropy` so you know whether Ghidra is analysing a packed stub.
2. **Overview:** `ghidra_inspect` with `action: "overview"` & `path: "<binary>"`. Read the program language, image base, total functions, imports, exports, & first functions.
3. **Find targets:** `action: "functions"` with `filter` (substring on name/signature) or `max_items`; pick `main`, interesting symbols (`win`, `flag`, `check`, `decrypt`), or functions touching inputs.
4. **Decompile:** `action: "decompile"`, `function: "<name or address>"`. Read the C, then use `action: "xrefs"`, `target: "<name or address>"` to see callers & how reachable it is.
   - Decompile a caller if the xref is one; follow comparisons, switch tables, & calls to imported functions (`system`, `printf`, `scanf`, `read`).
5. **Confirm with the binary:** cross-check addresses & strings with `binary_triage` or a quick disassembly; Ghidra's names & signatures are guesses unless symbols exist.
6. **Keep it bounded:** every action re-imports & analyses the binary (Ghidra startup dominates); use `max_items` (default 60, max 500) & `timeout_sec` (default 300, max 900). Do not pass shell syntax in a function name; names like `-bad` are refused.

## Report

- Program metadata & whether symbols were present.
- The functions that matter, with addresses & decompiled snippets for the key logic.
- A caller → callee path from input entry to the interesting branch or bug.
- Any uncertainty: Ghidra analysis is static & does not prove a runtime path; packed/obfuscated code may be mislabelled.
- Boundary: name & explain weakness classes, but do not generate exploit payloads unless the user drives it.

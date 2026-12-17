---
name: ctf-rev
description: Static reverse-engineering of a CTF or malware binary, triaging structure & mitigations with binary_triage, disassembling with objdump/radare2 if installed, recovering logic, & explaining any memory-safety bug class. Use for rev challenges & the static analysis of pwn binaries. It explains vulnerabilities; it does not generate exploits.
runAs: subagent
read-only: true
invocation: manual
---

# Static Reverse Engineering Playbook

Understand what a binary does & where it is unsafe, without running it. Everything here is read-only static analysis.

## Boundary

For a pwn binary this playbook names the bug class (stack overflow, use-after-free, format string, off-by-one, integer overflow), locates it, & explains why the mitigations do or do not stop it.

It does not produce a working exploit: no payload, no ROP chain, no shellcode. Explaining the vulnerability is the deliverable.

## Workflow

1. **Triage** with `binary_triage` on the binary. Read off: architecture, type, mitigations (NX, PIE, RELRO, canary, FORTIFY), memory-unsafe imports, interesting symbols (`win`, `system`, `flag`), W+X sections, & the attack-surface summary.
   - Read the `packer/entropy` line & any `packer signatures`. High entropy or a UPX/VMProtect/ASPack hit means static strings & imports understate the binary; name the packer & explain the unpack step for the user rather than trusting this view.
   - **Non-native bytecode / containers:** check for WebAssembly (`.wasm` -> `wasm2wat`), Python bytecode/bundles (`.pyc` / PyInstaller -> `dis` / `pyinstxtractor`), Java (`.jar`/`.class` -> `javap -c`), or .NET IL (`ilspycmd` / `monodis`).
   - If a `libc.so.6` ships with the challenge, triage it too & note its exact glibc version (which dictates heap allocator mechanics such as tcache/fastbin/unsorted-bin checks).
2. **Strings & encodings:** review the bucketed strings. Decode base64/hex blobs with `crypto_decode`. A flag is often built or compared in `.rodata`.
3. **Disassemble/decompile** the interesting functions if `objdump`, `radare2`, or Ghidra is installed (run them through the sandboxed tools, read-only):
   - If `sift-code doctor sift` reports Ghidra, use `ghidra_inspect` (`overview`, `functions` with a filter, `decompile`, `xrefs`) & follow `/ghidra`.
   - `objdump -d -M intel <file>` for a quick listing.
   - `radare2 -A -q -c 'afl; pdf @ main' <file>` for an analysed view.
   - Focus on `main`, the symbol flagged as interesting, & any input-handling routine.
4. **Recover the logic:** follow user input from its read (`scanf`, `read`, `fgets`, `gets`) to where it is used.
   - Note stack buffer sizes, comparisons against a key, & any check gating a `win`/`system` call.
   - **Obfuscation & anti-analysis cues:** flag `ptrace(PTRACE_TRACEME)` / `IsDebuggerPresent`, timing checks, opaque predicates, control-flow flattening, or custom VM dispatch loops (identify the bytecode array, opcode table, & virtual registers).
   - **Constraint-based checks:** when the binary validates input via a system of arithmetic/XOR/bitmask equations or a maze, extract the exact equations & recommend solving them with `z3` (or symbolic execution with `angr`).
5. **Explain the bug** (if any): the class (stack/heap overflow, UAF, double-free, format string, off-by-one, integer overflow, OOB index), the exact function & line/offset, which mitigation is absent, & in one or two sentences why that combination is exploitable. For Go or statically linked binaries, note the toolchain & that symbols may be in `.gopclntab`.
6. **Gadgets** (for pwn binaries): the `ROP candidates` section lists raw RET-terminated byte windows & offsets; they are candidates, not decoded instructions. Confirm promising ones with `ROPgadget` or `radare2 -qc "/R"` when installed, & remember this playbook explains the path to the bug, not a working chain.

## Report

- What the binary does, in a few sentences.
- The mitigation table from `binary_triage`.
- The vulnerability: class, location, missing mitigation, & why it matters.
- The intended path to the flag as far as static analysis shows it (e.g. "reach `win` at 0x1234, which reads `flag.txt`").

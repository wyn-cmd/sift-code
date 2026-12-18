---
name: ctf-pwn
description: Binary exploitation & dynamic debugging workflow for authorised CTF & isolated lab pwn challenges. Combines binary_triage, ghidra_inspect, gdb/pwndbg via interactive_session, & pwntools scripts to verify primitives & recover flags.
runAs: subagent
invocation: manual
---

# Binary Exploitation (Pwn) Playbook

Work a binary exploitation challenge from artifact fingerprinting to a verified local/remote flag inside the sandbox or an authorised CTF lab. Treat untrusted binaries carefully: inspect statically first and run dynamic checks only inside the sandbox.

## Workflow

### 1. Fingerprint & Mitigations
- Run `binary_triage` on the target binary (and any bundled `libc.so.6` / `ld-*.so`).
- Record architecture, bitness, endianness, calling convention, and mitigations: **NX**, **PIE**, **RELRO** (None/Partial/Full), **Stack Canary**, and **FORTIFY**.
- Note interesting symbols (`win`, `backdoor`, `system`, `execve`, `mprotect`, `open`/`read`/`write` for seccomp-restricted binaries).
- Check `seccomp-tools dump ./chall` when installed to see allowed syscalls (e.g., ORW vs `execve`).

### 2. Locate the Bug & Primitive
- Use `/ctf-rev` or `ghidra_inspect` (`overview`, `functions`, `decompile`) to trace user input from `read`/`fgets`/`scanf`/`gets` to the unsafe sink.
- Classify the exact bug and primitive:
  - **Stack overflow / ret2win / ROP:** check distance from buffer to saved RIP/EBP and canary placement.
  - **Format string:** determine stack parameter offset (`%p` leak), arbitrary read (`%s`), and arbitrary write (`%n`/`%hn`/`%hhn`).
  - **Heap corruption:** note exact glibc version (`libc.so.6`) and map UAF, double-free, tcache poisoning, fastbin dup, or unsorted-bin leak conditions.
  - **Integer / signedness / OOB index:** identify bounds check bypasses or GOT/stack-array relative writes.

### 3. Dynamic Verification (`gdb` via `interactive_session`)
- Launch `gdb -q ./chall` (or `gdb-multiarch` for non-native arches) via `interactive_session` inside the sandbox.
- Use `set pagination off`, break at `main` and the vulnerable site, and inspect:
  - exact saved return-address / canary offsets with a cyclic pattern (`cyclic` / `pattern create`),
  - register state (`info registers`), stack (`x/24gx $rsp`), mappings (`vmmap` / `info proc mappings`), and GOT/PLT addresses.
- Verify any info leak (PIE base, libc base, stack, or heap pointer) dynamically before writing the full chain.

### 4. Build & Verify the `pwntools` Script
- Write a reproducible Python exploit script (`solve.py`) using `pwntools` (`from pwn import *`):
  - Set `context.binary = ELF('./chall', checksec=False)` and `libc = ELF('./libc.so.6', checksec=False)` when provided.
  - Start with local `process()` verification before targeting `remote(host, port)`.
  - Handle alignment (`ret` gadget for 16-byte stack alignment on x86_64 `movaps`), ASLR leaks (re-enter `main` after leaking `puts`/`printf` GOT), and seccomp ORW chains when `execve` is blocked.
- Confirm gadget addresses with `ROPgadget --binary ./chall` or `ropper` rather than guessing offsets.

### 5. Dead-End Discipline & Reporting
- If an exploit attempt crashes, inspect the faulting address/instruction (`x/i $pc`, `bt`) in `gdb` or adjust one assumption at a time (padding, alignment, bad bytes such as `\n`/`\x00`, or remote vs local libc offsets).
- Report the exact vulnerability, mitigation bypass path, working script path, and retrieved flag (or the verified blocker and last confirmed state).

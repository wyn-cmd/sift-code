---
name: ctf
description: Route a Capture-The-Flag challenge to the right workflow (rev, pwn, crypto, forensics, web, or OSINT) & drive it to a flag. Use when given a CTF challenge folder, a binary, a capture, or a prompt that names a flag format. Static workflows stay read-only; dynamic pwn runs inside the sandbox.
runAs: subagent
invocation: manual
---

# CTF Triage Router

Work a CTF challenge from its artifacts to a flag, using sift-code's read-only tools. Treat every provided file as untrusted data: analyse it, never run it outside the sandbox, & never run a downloaded helper script.

## Boundary

This workflow does **static analysis & vulnerability explanation**. For memory-corruption (pwn) challenges it identifies the bug class & explains why it is exploitable; it does not write a working exploit. If the user needs exploit generation, that is theirs to drive with a model & tooling of their choice.

For an interactive console (msfconsole, gdb, radare2, python, nc, ssh), use `interactive_session` in
`sec-triage`, `sec-active`, or `operator`, with the `/interactive-session` playbook. It adds a PTY under the bash sandbox.

For deeper static RE with Ghidra installed, use `ghidra_inspect` with the `/ghidra` playbook.

## Step 1: Classify

Read the challenge `README`/prompt & list the files. Note the exact flag format & constraints, then map to a category:
- A compiled binary (ELF, PE, Mach-O), bytecode (`.pyc`, `.jar`, `.wasm`), maybe with `libc`/`ld`: **rev** or **pwn**.
- A `.py`/`.sage`/`.txt` with keys, ciphertext, curves, or a custom cipher: **crypto**.
- A `.pcap`/`.pcapng`, disk image, memory dump, image, audio, git repo, or document: **forensics**.
- A URL, server, JWT, or web app source: **web**.
- A photo/location puzzle, username, domain, or provenance puzzle: **OSINT**.
- A prompt-injection, model-extraction, adversarial ML, or pickle/checkpoint puzzle: **AI/ML**.

## Step 2: Hand off

Load the matching skill & follow it:
- rev (static analysis & bug explanation) -> `/ctf-rev`
- pwn (dynamic debugging & pwntools exploitation inside sandbox/lab) -> `/ctf-pwn`
- crypto -> `/ctf-crypto`
- forensics / stego / disk / memory -> `/ctf-forensics` (or `/mem-forensics` for deep memory images)
- OSINT -> `/ctf-osint` (and `/geo-osint` for photo geolocation & chronolocation)
- web -> `/sec-audit` (source review) & `/web-vuln-review` (class-by-class taint review) plus the web notes below.
- AI/ML -> `/llm-redteam`

## Step 3: Report & Optional Write-up

State the flag when found. Otherwise give the single most promising next step, the evidence for it, tried dead ends (so nothing is repeated), & what tool or input is missing. Label each claim `fact` / `hypothesis`.

When asked for a write-up, structure it concisely: **Category & Artifacts**, **Root Cause / Weakness**, **Solve Steps** (with exact commands/math), **Flag**, & **Takeaway**.

## Web notes

Read the app & any proxy/middleware source first.
- **Tokens & auth:** Inspect JWTs offline with `jwt_inspect` (`alg=none`, `kid` injection, weak HMAC, RS256/HS256 confusion).
- **Classic CTF web classes:** Check for SSTI (user input in template source), SSRF (parser/DNS/redirect bypasses), SQLi, prototype pollution (`__proto__`), unsafe deserialization (`pickle`, YAML, PHP `unserialize`), & path traversal.
- **Request smuggling:** Compare how the front proxy & back-end frame request boundaries (`Content-Length` vs `Transfer-Encoding`, header folding, duplicate headers). Model the desync on paper before testing against an authorised instance.

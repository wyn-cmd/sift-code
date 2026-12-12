---
name: ctf-forensics
description: Work a forensics CTF challenge, carving & inspecting pcaps, disk images, memory dumps, office/PDF files, & images for hidden data. Drives tshark_inspect, binary_triage, ioc_extract, & installed CLIs (binwalk, exiftool, foremost, steghide, john). Use for pcap, stego, & artifact-recovery challenges.
runAs: subagent
read-only: true
invocation: manual
---

# Forensics & Stego Playbook

Recover what is hidden in an artifact without altering it. Treat every file as untrusted data.

## Workflow by artifact

1. **First pass, any file:**
   - `file_carve` for the structure map: embedded signatures at every offset, where the container ends, & any appended data, with the `dd` command to carve it.
   - `binary_triage` for strings & flag-like buckets. `ioc_extract` for addresses, URLs, & hashes. `exiftool` (if installed) for metadata, GPS, & embedded thumbnails.
2. **Captures (.pcap/.pcapng):** decompress first if `.xz`/`.gz`. Use `pcap_inspect` then `tshark_inspect` (modes `dns`, `http`, `tls_sni`, `conversations`). Watch for:
   - data smuggled in DNS labels or ICMP payloads (exfiltration);
   - credentials or tokens in cleartext HTTP;
   - a TLS session whose key or secret appears elsewhere in the challenge (decrypt with it);
   - files reassembled from a stream (export & re-triage them).
3. **Images (stego):** `file_carve` first, then `binwalk` for anything it maps; `foremost`/`binwalk -e` to carve them; `steghide extract` when a passphrase is given or guessable; check LSBs & multiple bit-planes for PNG/BMP. An appended ZIP after image EOF is common.
4. **Archives & documents (PDF, office, .kdbx):** carve embedded objects; for a password-protected KeePass `.kdbx` or ZIP, derive the hash & crack with `john` against a wordlist (note this is offline cracking of a provided artifact, not an online attack). Read PDF object streams for hidden text or attachments.
5. **Memory dumps:** if Volatility is available, enumerate processes, network connections, & command lines, then dump the suspicious process & re-triage it. (A native memory-forensics tool is a planned sift-code feature; until then drive the external CLI through the sandbox.)

Use `file_carve` with `op: "hexdump"` to read a suspicious region, & `crypto_decode` on any encoded blob you recover.

## Report

- The artifact type & how the data was hidden.
- The recovered content or flag, with the exact step that surfaced it.
- Defanged indicators (via `ioc_extract`) so the write-up is safe to share.
- What remains to try & which tool or wordlist is missing.

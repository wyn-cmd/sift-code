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
2. **Captures (.pcap/.pcapng):** decompress first if `.xz`/`.gz`. Use `pcap_inspect` then `tshark_inspect` (modes `dns`, `http`, `tls_sni`, `conversations`, or `fields`). Watch for:
   - data smuggled in DNS labels or ICMP payloads (exfiltration);
   - credentials or tokens in cleartext HTTP;
   - a TLS session whose key or secret appears elsewhere in the challenge (decrypt with it);
   - USB HID captures (`usb.capdata` / `usbhid.data`) encoding keystrokes or mouse coordinates;
   - files reassembled from HTTP/SMB/FTP streams (export & re-triage them).
3. **Images & audio (stego):**
   - Images: `file_carve` first, then `binwalk` for anything it maps; `foremost`/`binwalk -e` to carve them; `steghide extract` when a passphrase is given or guessable; check PNG chunk anomalies (IDAT/tEXt/zTXt, manipulated IHDR dimensions), palette indices, & LSBs across bit-planes. An appended ZIP after image EOF is common.
   - Audio (WAV/MP3/FLAC): inspect metadata, check for spectrogram text/images, DTMF/Morse tones, reversed tracks, or LSB data in uncompressed PCM samples.
4. **Archives, documents & git repos (PDF, OOXML, .kdbx, .git):**
   - Carve embedded objects; for a password-protected KeePass `.kdbx` or ZIP, derive the hash & crack with `john` against a wordlist (offline cracking of a provided artifact only).
   - Read PDF object streams & incremental updates for hidden text or attachments; inspect OOXML (`.docx`/`.xlsx`/`.pptx`) as ZIP archives for `docProps/core.xml`, comments, hidden sheets, & VBA macros.
   - For `.git` directories, run `gitleaks_scan` & inspect `git log --all --stat`, stashes, reflogs, & dangling objects (`git fsck --full`).
5. **Disk images & timelines:** use `disk_inspect` (read-only Sleuth Kit `mmls`, `fsstat`, `fls`, `istat`, `icat` in an isolated container) to list partitions, deleted files, & inode contents, & `plaso_timeline` to correlate filesystem/event timestamps.
6. **Memory dumps:** use `volatility_inspect` (or the `/mem-forensics` skill) to enumerate OS metadata, processes (`windows.pstree`, `linux.pstree`), command lines, network connections, & injected regions inside the isolated offline container.

Use `file_carve` with `op: "hexdump"` to read a suspicious region, & `crypto_decode` on any encoded blob you recover.

## Report

- The artifact type & how the data was hidden.
- The recovered content or flag, with the exact step that surfaced it.
- Defanged indicators (via `ioc_extract`) so the write-up is safe to share.
- What remains to try & which tool or wordlist is missing.

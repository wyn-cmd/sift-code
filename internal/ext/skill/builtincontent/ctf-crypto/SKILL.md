---
name: ctf-crypto
description: Analyse a cryptography CTF challenge, identifying the scheme from its source, naming the weakness class (weak PRNG/LCG, LFSR, small or shared RSA parameters, nonce reuse, ECB, padding oracle, known-plaintext), & planning the recovery. Use for crypto challenges with a script & sample output. Analysis & maths only.
runAs: subagent
read-only: true
invocation: manual
---

# Cryptography Analysis Playbook

Read the challenge's own source, work out the scheme, & find the structural weakness that recovers the key or plaintext.

## Workflow

1. **Triage the data** with `crypto_decode` (default `op: "detect"`) on each ciphertext or output file. It tries base64/base32/hex/url/ascii85/base58, reports entropy & the index of coincidence, & names a likely hash type.
   - Classical layers: `op: "rot"` brute-forces Caesar shifts; `op: "xor"` brute-forces a single-byte key, or applies a known key (text or `0x` hex); `morse`, `bacon`, `binary`, `atbash`, `vigenere` (with `key`), & `reverse` decode common CTF encodings.
   - A low index of coincidence with printable output suggests Vigenere or repeating-key XOR; high entropy with no clean decode suggests real encryption, so move to the generator.
2. **Read the generator.** Crypto challenges ship the code that made the output (`chall.py`, `dist.py`, `cipher.py`). Read it fully before touching the data. Identify: the primitive, the key/seed source, the randomness, & exactly what is leaked in the output file.
3. **Match a weakness class:**
   - **PRNG/LCG:** a linear congruential or Mersenne-Twister stream whose state is recoverable from enough outputs. Note the modulus & how many samples leak.
   - **LFSR:** output bits are linear in the seed; enough consecutive bits solve the taps by linear algebra over GF(2).
   - **RSA:** small `e` (cube root), shared/`gcd` factors across moduli, close primes (Fermat), partial-key leaks, or unpadded signatures.
   - **Stream/one-time pad:** nonce or keystream reuse -> XOR of plaintexts.
   - **Block:** ECB (identical blocks), CBC bit-flipping, or a padding oracle.
   - **Custom cipher:** express each output byte as a function of key bytes; look for linearity, a small keyspace, or a known-plaintext (the flag prefix).
4. **Use the known plaintext.** The flag format (e.g. `flag{`, `LNC{`) is known plaintext at offset 0; use it to anchor the recovery.
5. **Plan the solve** as explicit maths or a short script sketch: what is collected, the equations, & the library (`pycryptodome`, `sympy`, `sage`). Keep any script you write in your own directory, not beside the challenge data, & run Python with `-I`.

## Report

- The scheme & exactly what the output leaks.
- The weakness class & why it applies here.
- The recovery steps as maths, with the known-plaintext anchor.
- The libraries or computations needed, & any missing parameter.

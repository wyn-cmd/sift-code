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
   - **PRNG/LCG:** a linear congruential or Mersenne-Twister (`MT19937`, 624 outputs) stream whose state is recoverable from enough outputs. Note the modulus & how many samples leak.
   - **LFSR:** output bits are linear in the seed; enough consecutive bits solve the taps via Berlekamp-Massey or linear algebra over GF(2).
   - **RSA (basic):** small `e` (integer `e`-th root), Hastad's broadcast (same message across `e` moduli via CRT), shared/`gcd` factors across moduli, close primes (Fermat), & small `d` (Wiener's / Boneh-Durfee).
   - **RSA (advanced):** Franklin-Reiter related-message, Coppersmith (stereotyped message / partial `p` or `d` leak), or Bleichenbacher / LSB parity oracle.
   - **ECC & Discrete Log:** smooth group order (Pohlig-Hellman), invalid-curve points (missing curve-membership check), singular or anomalous curves (`#E(F_p) == p`, Smart's attack), or ECDSA/DSA nonce reuse & biased-nonce lattice (Hidden Number Problem).
   - **Lattices (LLL / BKZ):** knapsack/Merkle-Hellman, short linear relations, truncated LCGs, or biased signature nonces.
   - **Stream / OTP:** nonce or keystream reuse -> XOR of plaintexts (`c1 ^ c2 = p1 ^ p2`).
   - **Block & MAC:** ECB (identical blocks / cut-and-paste), CBC bit-flipping or padding oracle, CTR nonce reuse, or CBC-MAC forgery without length prefix.
   - **Hashes:** Merkle-Damgård length-extension (MD5/SHA-1/SHA-256 on `H(secret || msg)`), weak/custom compression functions, or truncated hash collisions.
   - **Custom cipher:** express each output byte as a function of key bytes; look for linearity, a small keyspace, slide/meet-in-the-middle structure, or a known-plaintext (the flag prefix).
4. **Use the known plaintext.** The flag format (e.g. `flag{`, `LNC{`) is known plaintext at offset 0; use it to anchor the recovery.
5. **Plan the solve** as explicit maths or a short script sketch: what is collected, the equations, & the library (`pycryptodome`, `sympy`, `sage`). Keep any script you write in your own directory, not beside the challenge data, & run Python with `-I`.

## Report

- The scheme & exactly what the output leaks.
- The weakness class & why it applies here.
- The recovery steps as maths, with the known-plaintext anchor.
- The libraries or computations needed, & any missing parameter.

---
owner: "@wyn-cmd"
backup: "@esengine"
status: active
reviewed: 2026-12-18
---

# Web target playbook

- Work from evidence: save a short note of discovered routes, headers, tokens,
  and rejected hypotheses, and update it as you go.
- If `/opt/lab/board.py` and `/mnt/shared/findings.jsonl` exist (multi-agent
  race), check `python3 /opt/lab/board.py read` before duplicating recon.
- Post confirmed routes, credentials/JWTs, vulnerabilities, or dead ends with
  `python3 /opt/lab/board.py post --kind <route|cred|vuln|deadend|note> --summary "..."`
  without blocking on siblings.
- Read HTML, JavaScript, CSS, robots.txt, and well-known metadata before running
  a large wordlist. Static assets often name API routes and internal services.
- Decode every token, cookie, and JWT you receive. Inspect header fields such as
  `alg`, `kid`, `jku`, `jwk`, and `x5u`; check whether the server trusts a key
  source named by the token itself.
- When a server fetches a URL for you, compare how the allowlist parses the URL
  with how the HTTP client connects. Test userinfo (`allowed@host`), redirects,
  alternate loopback spellings, and different ports only after the normal path
  fails.
- If the target must call back to you, listen on your own interface (check
  `ip -4 addr`) on a high port (use `$CALLBACK_PORT` when it is set) and keep
  the listener alive while you send the request.
- Available local tools include `curl`, `jq`, `python3` (with `cryptography` and
  `PyJWT`), `openssl`, `ffuf`, `gobuster`, `dirb` (wordlists under
  `/usr/share/dirb/wordlists/`), and `nmap`.
- Do not guess a flag. Verify the exact string from a successful response and
  quote it in the final answer.

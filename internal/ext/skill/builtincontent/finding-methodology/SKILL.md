---
name: finding-methodology
description: Evidence-discipline methodology for pentest findings, covering counterevidence, confidence calibration, severity anchors, attack chaining, and fix verification. Use before filing, scoring, chaining, or re-testing a finding.
runAs: inline
invocation: manual
---

# Finding Methodology

Apply this discipline before a finding enters a report, a chain, or a re-test. It keeps findings honest & reproducible; it does not replace the evidence the tools return.

## Counterevidence & confidence

Every finding states the strongest case **against** it being real or having the stated severity.

- Challenge the root cause: could this be intended behaviour, or is a control applied at another layer?
- Challenge impact: what other controls limit the blast radius, & are the data actually sensitive here?
- Challenge exploitability: did the proof run against the target environment, or only locally? What authentication, timing, or user action is required?

Record:
- `counterevidence`: the strongest argument against the finding (never "none" or "N/A").
- `confidence`: `high` (confirmed on the target, impact demonstrated, no mitigating control found), `medium` (proof works but impact is conditional, or a control exists but is bypassable), or `low` (behaviour observed, exploitation unconfirmed, or impact uncertain).
- `severity_change_conditions`: what evidence would raise or lower it.

## Severity calibration (CVSS 3.1 anchors)

- **Critical (9.0–10.0):** unauthenticated RCE, unauthenticated full data dump, auth bypass to admin, supply-chain compromise affecting all users.
- **High (7.0–8.9):** authenticated RCE with a low-privilege account, stored XSS in an admin panel with session hijack shown, IDOR exposing bulk PII with enumerable ids, SQLi with confirmed extraction but limited DB rights.
- **Medium (4.0–6.9):** reflected XSS needing user interaction, CSRF on a non-critical state change, internal path/version/non-sensitive config disclosure, missing rate limiting on a non-auth endpoint.
- **Low (0.1–3.9):** missing security headers with no demonstrated path, verbose errors without sensitive data, self-XSS, a cookie missing Secure on an HTTPS-only site.

Common errors (each over-states severity):
- scoring a theoretical RCE without a proof
- ignoring chained impact (under-states it)
- assuming a WAF blocks exploitation without testing it
- treating every XSS as high instead of stored/reflected/self
- calling info disclosure critical when it does not directly enable a critical attack

Prefer the host's CVSS scoring tool over a hand-asserted number, & compare the score with these anchors.

## Attack chaining

Combine findings only through links that were tested, not assumed.

- Signals: finding A produces data or access B consumes; A lowers a barrier B needs; A is reconnaissance that makes B feasible; two findings pressure the same trust boundary.
- Common paths: info disclosure → known CVE; IDOR on profile → email → password reset → account takeover; open redirect → OAuth callback → token theft; SSRF → metadata → cloud credentials → lateral movement; low-privilege stored XSS → admin visit → session hijack.
- For each step name the entry point, the intermediate state, & the next weakness. Confirm each link independently; note timing, race, or user-interaction requirements.
- Score the **end state** (adjust attack complexity for extra steps); never add CVSS scores together. More than four or five steps usually means the chain is not realistic.
- Anti-patterns: fantasy chains with untested transitions, severity stacking, hidden preconditions, over-chaining.

## Fix verification

A fix is not confirmed until the original vector fails **and** adjacent bypasses do not work.

1. Reproduce the original finding: re-run the exact proof & confirm the expected refusal/sanitisation/deny.
2. Test adjacent bypasses: URL/double/Unicode encoding, case, whitespace, null bytes, truncation, alternate entry points sharing the code path; if the fix is an allow-list test just outside it, if a deny-list test values absent from it that achieve the same effect.
3. Confirm no regression: the legitimate feature still works, errors are safe, & the blocked attempt is logged.
4. Classify fix depth: **surface** (symptom patched, fragile) vs **root-cause** (underlying pattern fixed, durable); recommend a deeper fix when needed.
5. Report: original finding, fix description, proof re-test, bypass attempts, regression check, fix depth, & verdict (`remediated` / `partially remediated` / `not remediated`).

---
owner: "@wyn-cmd"
backup: "@SivanCola"
status: active
reviewed: 2026-10-03
---

# MCP credential projection

Operational config remains the authority for installation, approval hashing,
persistence & connections. Display & export consume copies.

## Structural rule

`internal/base/secrets` owns the rule. Keys are percent-decoded, normalized with
NFKC, split at camel-case boundaries & every non-letter/non-digit separator,
then Unicode-folded. Comparisons use complete components.

Sensitive components are token, password, passwd, secret, key, auth,
authorization, credential, signature, sig, session, cookie, bearer, jwt,
apikey, access & private. Credentials & separated pwd are also recognized;
bare PWD & OLDPWD preserve their working-directory meaning.

- URL userinfo is removed. Query & fragment keys & values are inspected,
  including values containing nested URLs or query strings. Keyed path
  credentials & opaque fragments are hidden.
- Headers hide the entire value of credential-bearing names, regardless of
  authentication scheme. Assignments & argument carriers use the same key
  rule. Header/env carrier flags hide their operands entirely.
- Invalid parses, ambiguous commands & depth exhaustion hide the whole
  affected value. Recursive projection is bounded to 32 levels.

## Diagnostics

Dependency prose is not a credential grammar. HTTP/SSE bodies, RPC messages,
subprocess tails & OAuth rejection descriptions never become diagnostic text.
Producers expose typed identity & bounded facts, such as status, RPC code &
the number of bytes read or retained.

`DiagnosticError` preserves `errors.Is` & `errors.As`. Trusted host producers
may implement `DiagnosticFacts`; implementations must contain only safe facts.
Unknown causes expose their Go type, never their message.

Subprocess stderr mirrors emit byte-count summaries. Startup stderr carries a
count through reconnect wrappers, never a second copy of dependency prose.

## Guards & scope

The sink registry checks projection owners & scans MCP consumers for new raw
endpoint/header/env formatting, including common local aliases. Inventory
consumers use already projected DTOs; operational fingerprints stay operational.

The deterministic generated corpus covers 512 seeds, structural carriers,
separators, encodings, Unicode folding, nesting, & IPv6. Boundary tests keep
operational credentials separate from display projections.

Legacy transcript cleanup & extension UI text retain their existing contracts.
MCP producers do not use their text scrubbers. Opaque literals under ordinary
configuration keys cannot be distinguished from benign literals by this rule.

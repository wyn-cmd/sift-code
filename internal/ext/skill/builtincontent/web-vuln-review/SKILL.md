---
name: web-vuln-review
description: Read-only source-review playbook for web vulnerability classes (SSRF, SSTI, XXE, deserialization, path traversal, command injection, SQLi, IDOR/authz, prototype pollution, ReDoS, request smuggling). Use semgrep_scan + grep/read to trace sources to sinks, then confirm reachability & explain the weakness class.
runAs: subagent
read-only: true
invocation: manual
---

# Web Source-Review Playbook

Hunt weaknesses in application source by tracing untrusted input to dangerous sinks. This playbook is read-only static review: it names & locates a flaw and explains why it is reachable; it does not build working exploit payloads. Live confirmation belongs to `web_crawl` or `sqli_check` in an authorised mode.

## Workflow

1. **Map the attack surface.** Identify routes, handlers, middleware, auth/session code, template rendering, deserialization, file access, and outbound HTTP clients. Skim configuration for framework & language versions.
2. **Run automated help first:** `semgrep_scan` with workspace rules or a `p/<pack>` (for example `p/owasp-top-ten`). Treat scanner hits as leads, not findings; a rule match without a reachable source is not a finding.
3. **Trace each class manually** with `grep`/`read_file` using the source → sink table below. Note the exact `path:line` for source, sink, and any validation in between.
4. **Test the guard, not the phrase.** A sanitiser or allow-list only counts if it constrains the value the sink actually consumes (after decoding, resolution, canonicalisation, or redirect). Record the bypass class if it does not.
5. **Report** using `finding-methodology`: strongest counterevidence, confidence, severity anchors, chainable impacts, and concrete remediation. Mark each class tested, ruled out (with reason), or not tested.

## Source → sink table

| Class | Sources to grep | Sinks to inspect | What makes it real |
| --- | --- | --- | --- |
| SQLi | query/form/header/path params, JSON bodies | raw SQL concatenation, ORM `where`/`Raw`/`query` string APIs | input reaches a query string without parameter binding; ORDER BY/table identifiers need allow-lists |
| Command injection | params, filenames, env, headers | `os/exec`, `subprocess`, `system`, `exec`, `Runtime.exec`, template helpers | shell metacharacters reach a shell string; argv-array calls are safe unless the binary itself evaluates input |
| SSTI | reflected/stored params, DB values rendered later | `render_template_string`, Twig/Freemarker/Velocity/Handlebars, template built from user input | user input is part of the template *source*, not merely a context variable |
| SSRF | any URL/host parameter | HTTP clients, fetchers, webhook/image-proxy endpoints | check happens before DNS resolution, redirects are followed, or private/metadata IP literals & redirect targets are not pinned/blocked |
| XXE | XML/SOAP/SVG/DOCX parsers | parsers with external entities or DTDs enabled | parser resolves external entities/parameter entities or performs network/file fetches |
| Deserialization | cookies, tokens, queue messages, uploads | `pickle`, Java `ObjectInputStream`, .NET `BinaryFormatter`, YAML unsafe load, PHP `unserialize`, Node `node-serialize` | untrusted bytes reach a native object deserializer with gadget-capable types present |
| Path traversal | filenames, keys, archive entries | `open`/`readFile`/`sendFile`/archive extraction | path join happens before canonicalisation, or `..`, absolute paths, or symlink resolution escape the intended root |
| IDOR / missing authz | object ids, tenant ids, route params | handlers loading by id without owner/tenant scope | authorization checks only authentication, or checks the wrong object/role; enumerable ids are reachable |
| Auth bypass | login/reset/MFA/SSO callbacks | session state machines, token verification, redirect targets | a step can be skipped, replayed, or confused; token signature/audience/expiry not enforced |
| Prototype pollution | JSON merge/query parsers | recursive merge/assign/clone, `lodash` merge, config overrides | `__proto__`/`constructor.prototype` reaches a merge on server-side objects and influences later lookups |
| ReDoS | user-controlled strings | backtracking regex engines (`re`, PCRE, JS RegExp) | a pathological nested quantifier/alternation is reachable with attacker input |
| Request smuggling | proxy + backend stack | mismatched `Content-Length`/`Transfer-Encoding` handling, header folding, duplicate headers | front proxy and backend frame request boundaries differently |

## Guard checks worth inspecting

- **SSRF:** is the host resolved & pinned to an IP before the request? Are loopback, link-local, metadata, and redirect targets blocked after resolution? Does `Host`/URL parser ambiguity (`user@host`, decimal/octal IPv4, IPv6-mapped addresses) let a denied host pass?
- **Path handling:** `filepath.Clean`/`path.resolve` is not enough if a symlink can point outside the root; check real-path confinement and archive-entry normalisation.
- **SQLi:** parameterised queries are safe; identifiers (table/column/direction) are not parameterisable, so require an allow-list.
- **Template injection:** escaping applies to context values; user-controlled template source is a different bug and escaping does not cover it.
- **Deserialization:** prefer allow-listed data formats; a type filter with gadget-capable classes still present is not a fix.

## Boundary

Name the weakness class, locate source → guard → sink, and explain why it is reachable and what impact follows. Do not write or run a working exploit payload.

Use `semgrep_scan` for breadth, `grep`/`read_file` for reachability, `finding-methodology` before filing, and `web-pentest` / `web_crawl` when the user asks for an authorised live test.

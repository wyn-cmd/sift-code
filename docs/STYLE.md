---
owner: "@wyn-cmd"
status: active
reviewed: 2026-12-17
---

# Style guide

How code, docs, release notes, and commits are written in `sift-code`. Code rules that are already enforced live elsewhere and are linked here instead of repeated.

## Where the rules live

| Topic | Source |
| --- | --- |
| Go formatting, errors, exported docs | [CONTRIBUTING.md](../CONTRIBUTING.md), enforced by `gofmt` and `golangci-lint` |
| Comment budgets and file size | [REASONIX.md](../REASONIX.md), enforced by `go run ./tools/repolint` |
| Prose, notes, Python, commits | This file |

## Prose in docs, READMEs, and release notes

- Write in plain sentences. Say what changed and why it matters to a user.
- Do not use em dashes or en dashes. Use a comma, a period, or parentheses.
- Avoid semicolons and colons in sentences. Split into two sentences or use a list. Colons are fine in code, tables, and a heading that introduces a list.
- Use "and", not "&", in new text. Older pages still use "&" and can be fixed when they are touched anyway.
- Write one paragraph per line. Do not hard wrap at a column, so diffs show whole sentences and the rendered page reflows.
- Use sentence case for headings.
- Prefer concrete names (`web_crawl`, `/exit`) over adjectives such as "robust" or "seamless".
- Do not add emoji, marketing phrasing, or filler openers such as "This PR aims to".

## Release notes

- One section per version in [SIFT_RELEASE.md](SIFT_RELEASE.md) with a one sentence summary, then a **Changes** list.
- Start each bullet with a past tense verb (Added, Fixed, Removed, Changed). Name the command, tool, or setting in backticks.
- Put upgrade steps in a separate **Upgrade notes** list only when a user must act.
- Pair every release with a pull request body table (Cause, Blast radius, Neighbouring behaviours tested, Why this layer).

## Python

- Docstrings are one short sentence in the imperative or descriptive mood, with no section scaffolding (`Args:`, `Returns:`) unless the signature is genuinely unclear.
- Follow the same punctuation rules as prose. No em dashes and avoid semicolons in docstrings and comments.
- Comments explain a constraint, never narrate the code. The comment budgets in `REASONIX.md` apply.
- Format with `ruff format` defaults and keep imports sorted.

## Commits and pull requests

- Use Conventional Commits (`feat(tui): ...`, `fix(sift): ...`), subject under 72 characters, no trailing period.
- The body explains the cause and the behaviour change, wrapped by nobody. Put incident history here, not in code comments.
- Do not add `Co-Authored-By` trailers or tool attribution lines.
- Do not commit agent or assistant instruction files (`AGENTS.md`, `CLAUDE.md`, `.claude/`) or any local paths, personal emails, tokens, or hostnames. Use the GitHub noreply address for commits.

## Checklist before a pull request

1. `gofmt -l .` prints nothing and `go vet ./...` passes.
2. `go run ./tools/repolint` is clean without widening its baseline.
3. New prose passes the rules above. A quick check is `git diff | grep -nE "—|–"`.
4. No secrets or personal data appear in the diff.

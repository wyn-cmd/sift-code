<!--
Target branch: 2.x features & fixes go to `studio`. 1.x takes bug fixes,
provider/API compatibility, release/updater, security, & platform stability
only, on `main-v2`.

Pull requests are limited to maintainers & invited contributors; one from
anyone else is closed automatically. Open an issue instead.
-->

## Summary

-

## Cause

-

## Blast radius

-

## Neighbouring behaviours tested

-

## Why this layer

-

## UI changes

<!--
Delete this section if the PR touches nothing under `desktop/frontend-next/src`
or the website pages.
-->

- Screenshots, before & after: light & dark, a wide window & a phone-width one (about 390 px). Attach them to this description.
- Entries moved, hidden or removed: none / list each one.
- Do not retire UI with `display: none !important` or a feature flag.

## Issues

<!--
If this resolves a report, put `Fixes #123` on its own line: GitHub only
auto-closes from a bare line, so `- Fixes #123` in a list does nothing & the
report stays open. If it only relates to one, use `Refs #123` instead: the
release workflow then asks that reporter to verify once the fix ships.
-->

## Verification

-

For a GSAP to WAAPI/CSS migration (or any cross-API replacement), document
the source-to-target contract here: easing syntax, time units, callbacks,
cancellation, reduced-motion behavior, & failure fallback. Verification must
assert that the target API was actually called; a mock that silently skips it
does not count.

## Disclosure

- [ ] AI assistance was used for this change (optional; for transparency only, it does not change how the change is reviewed)

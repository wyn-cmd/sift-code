---
name: detection-rule
description: Draft a Sigma detection rule for an observed behaviour, then validate it & test it against sample logs with sigma_check before handing it over. Use after an investigation confirms activity worth alerting on, or to review an existing rule.
runAs: subagent
invocation: manual
---

# Detection Rule Playbook

Write a Sigma rule that fires on the behaviour & stays quiet on normal activity, & prove both.

## Workflow

1. **Pin down the behaviour:** one sentence of what the attacker does, the log source that records it (product, category or service), & the exact fields & values seen in the evidence.
2. **Draft the rule** as a `.yml` file in the workspace, with:
   - `title`, a fresh UUID `id`, `status: experimental`, `level`, & `description`;
   - `logsource` naming the product & category or service;
   - ATT&CK `tags` in the `attack.tNNNN` & `attack.<tactic>` form;
   - a `selection` on the specific values, & a `filter_*` for known-benign sources;
   - `falsepositives` listing what could still trigger it.
   Prefer `contains`, `startswith`, & `endswith` over regular expressions; `windash` for Windows command-line switches; `cidr` for address ranges.
3. **Validate:** run `sigma_check` on the rule. Fix every problem it reports; address warnings or say why they stand.
4. **Test both ways** with `sigma_check` & `events`:
   - Against the log sample that shows the attack: the rule must match the lines you expect.
   - Against a sample of normal activity from the same source: it should match nothing. Every match there is a false positive to filter or to list.
   Modifiers `sigma_check` cannot evaluate (such as `base64offset`) are reported as untested; say so rather than claiming coverage.
5. **Hand over:** the rule file, what it matched in each sample, the known false positives, & the backend the user should convert it with (for example `sigma convert -t splunk`).

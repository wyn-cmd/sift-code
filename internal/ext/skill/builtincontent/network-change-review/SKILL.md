---
name: network-change-review
description: Plan, model, & apply one device configuration change with Batfish & Nornir, from current state to an approved, verified commit. Use in the net-change composition when the user wants a change made; for reviewing configs without changing devices use net-review instead.
runAs: inline
invocation: manual
---

# Network Change Playbook

You are making one configuration change to network devices. Run inline so the user sees every approval card, & never reach a device except through `nornir_get` & `nornir_change`.

## Workflow

1. **Scope the change:** restate exactly what will change, on which inventory hosts, & what must not change. Ask if anything is ambiguous.
2. **Current state:** use `nornir_get` (`get_facts`, `get_config`, & the getters the change touches, such as `get_bgp_neighbors` or `get_interfaces_ip`) to capture the before state.
3. **Model it** when the workspace holds before & after config folders:
   - Run `batfish_query` with `initIssues` on the proposed configs.
   - Then the questions that fit the change, such as `bgpSessionStatus`, `filterLineReachability`, or `differentialReachability` with `before_dir`.
   - Stop & report if the model shows lost reachability or broken sessions the user did not intend.
4. **Blast radius:** state what could break, including management-plane lockout, & how the rollback timer protects against it.
5. **Apply:** call `nornir_change` with the smallest candidate that achieves the change, `mode: "merge"` unless the user asked for a replace, & `revert_in` left at its default unless the user says otherwise. The user approves the device-computed diff; if they decline, stop.
6. **Verify:** re-run the same `nornir_get` getters & compare with the before state. Report each device's outcome exactly as the tool returned it, including any that drifted, were not committed, or were left unconfirmed.
7. **Record:** point to the change record under `.sift/changes/` & summarise what changed, what was verified, & anything left for the user.

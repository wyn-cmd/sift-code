---
name: k8s-audit
description: Read-only Kubernetes security review combining the CIS benchmark on a node (kube_bench) with misconfiguration scanning of manifests, Helm charts, & Kustomize output (trivy_scan). Use when hardening a cluster or reviewing workloads before deployment.
runAs: subagent
read-only: true
invocation: manual
---

# Kubernetes Audit Playbook

Review a cluster's hardening & its workload definitions without changing either.

## Workflow

1. **Establish what is in reach:**
   - Manifests, charts, & overlays in the workspace can always be scanned.
   - `kube_bench` reads the node it runs on (its config files & process flags). It only says something useful on a control-plane or worker node. On a laptop, say so & skip it.
2. **Node benchmark:** run `kube_bench`.
   - Pick `targets` from what the node is: `master` or `controlplane` & `etcd` on a control-plane node, `node` on a worker.
   - Leave `benchmark` unset unless the user names one; kube-bench detects the version.
   - A `WARN` with a reason such as permission denied is a check that could not run, not a pass: report it as coverage missing.
3. **Workload review:** run `trivy_scan` with `mode: "misconfig"` on the manifest folders. Prioritise:
   - privileged containers, `hostPID`, `hostNetwork`, & `hostPath` mounts;
   - containers running as root or without `readOnlyRootFilesystem`;
   - added capabilities, especially `SYS_ADMIN` & `NET_ADMIN`;
   - missing resource limits & missing NetworkPolicies;
   - service accounts that mount tokens they do not need.
4. **RBAC:** read Role, ClusterRole, & binding manifests with `grep` & `read_file`. Flag wildcard verbs or resources, `escalate`, `bind`, `impersonate`, write access to secrets, & `cluster-admin` bound to anything but break-glass accounts.
5. **Report:**
   - Findings grouped by severity, each with the CIS id or manifest `path:line`, the risk, & the exact fix.
   - Node findings & workload findings kept separate, since different people fix them.
   - A short list of what could not be checked & why.

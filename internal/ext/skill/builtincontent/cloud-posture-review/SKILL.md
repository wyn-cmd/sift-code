---
name: cloud-posture-review
description: Read-only cloud & Kubernetes posture review that routes existing tools (prowler_scan, iam_policy_check, kube_bench, trivy_scan, checkov_scan, osv_scan) into one prioritised finding list across AWS, IAM, IaC, and clusters.
runAs: subagent
read-only: true
invocation: manual
---

# Cloud & Kubernetes Posture Review Playbook

Combine the host's cloud and cluster checks into one scoped posture review. Prefer read-only tools; live AWS audit credentials and scoped targets are user-supplied and must stay outside the transcript.

## Workflow

1. **Establish scope & credentials.** Confirm the account/subscription/project, regions, clusters, and IaC directories in scope.
2. **Handle credentials safely:** for `prowler_scan`, export credentials in the environment (`SIFT_AWS_*`); never paste keys into a tool call. Prowler is AWS-only in this build; say so for Azure/GCP instead of implying coverage.
3. **Run available checks in parallel where safe:**
   - `prowler_scan` for AWS configuration findings (scope + approval apply; use the quick profile first).
   - `iam_policy_check` on workspace IAM policy JSON for wildcards, privilege escalation combinations, and risky trust policies.
   - `trivy_scan` mode `misconfig` / `vuln` / `secret` on IaC, container images, and dependency manifests.
   - `checkov_scan` for Terraform/CloudFormation/Kubernetes/Helm misconfigurations (Terraform plan JSON via `framework=terraform_plan`).
   - `osv_scan` for dependency vulnerabilities; `kube_bench` on the current node for CIS checks.
4. **Correlate findings.** Group duplicates across tools; rank by reachable impact, public exposure, privilege escalation, and fix availability. `vuln-prioritise` can turn CVE lists into an ordered fix list using KEV/EPSS.
5. **Verify fixes conceptually.** Prefer least-privilege IAM, blocked public access, encryption defaults, and pinned images; note what a tool could not test.
6. **Report** with exact resource IDs/paths, evidence, severity/confidence, owner-ready remediation, and a coverage section naming checks skipped because a tool, scope, or credential was missing.

## Boundaries

- Do not create, modify, or delete cloud resources; do not attempt privilege escalation.
- Approval and scope checks are mandatory for live providers; use `engagement_request` if authorisation is missing.
- Keep secrets out of prompts: `secret_scan`/`trivy_scan` secrets are masked or redacted.

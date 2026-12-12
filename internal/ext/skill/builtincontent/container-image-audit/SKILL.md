---
name: container-image-audit
description: Read-only audit of container build files & Kubernetes manifests in the workspace for vulnerable packages, misconfiguration, & baked-in secrets with Trivy. Use for Dockerfiles, Compose files, Helm charts, & manifests; for a whole-codebase audit use sec-audit instead.
runAs: subagent
read-only: true
invocation: manual
---

# Container Image Audit Playbook

Audit container definitions in the workspace in a read-only posture. Never build or run an image.

## Workflow

1. **Inventory:** use `glob` to find `Dockerfile*`, `*compose*.y*ml`, `Chart.yaml`, & Kubernetes manifests.
2. **Misconfiguration:** run `trivy_scan` with `mode: "misconfig"` on each folder. Check in particular for:
   - Running as root (no `USER`), privileged containers, `hostPath`, `hostNetwork`, `hostPID`, or added capabilities.
   - Missing resource limits, missing `readOnlyRootFilesystem`, & `allowPrivilegeEscalation` left on.
   - Unpinned base images (`latest` or no digest) & `ADD` from remote URLs.
3. **Secrets:** run `trivy_scan` with `mode: "secret"` & `secret_scan` on the same paths; secrets in build files or `ENV` lines end up in every image layer.
4. **Vulnerable packages:** run `trivy_scan` with `mode: "vuln"` on lock files & manifests, restricted to HIGH & CRITICAL first. It is offline by default; set `update_db: true` only when the user accepts the download.
5. **Report:**
   - Findings by severity with the exact `path:line`, the fix (a concrete Dockerfile or manifest change), & whether it blocks deployment.
   - Map findings to MITRE ATT&CK where they fit: T1611 (escape to host) for privileged or host-mounted pods, T1552.001 (credentials in files), T1525 (implant internal image) for unpinned or remote base images.

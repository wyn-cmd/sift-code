---
owner: "@wyn-cmd"
status: active
reviewed: 2026-12-14
---

# Shipping a `sift-code` release

How a prepared `sift-code` branch becomes a tagged GitHub release. The worked values below are for `v0.8.0`.

## Owners

| Role | Who |
| --- | --- |
| Maintainer & release approver | [wyn-cmd](https://github.com/wyn-cmd), the only maintainer since the fork |
| Shipping agent | Any agent or person the maintainer asks to run these steps |

## Preconditions

1. The release branch MUST hold every change for the version; for `v0.8.0` that is `feat/v0.8.0-hardening`, branched from `main` after `v0.7.0`.
2. The previous release MUST be tagged on `main` (`v0.7.0` is).
3. The shipper MUST have `git` push access & the GitHub CLI (`gh`), authenticated as the maintainer or with their approval.
4. The machine SHOULD have Go at the `go.mod` toolchain (`go1.26.11`), `zip`, & `sha256sum` or `shasum`.
5. `make realbin` SHOULD have passed on the release commit or the changes since its last pass MUST NOT touch an external adapter. It needs podman (or Docker), uv, & network access.

## Steps

1. Run the local gates from `REASONIX.md` on the release branch:

```sh
gofmt -l .
go vet ./...
GOTOOLCHAIN=go1.26.11 make lint
make check
go test ./internal/tools/sift/... ./internal/frontend/... ./internal/base/... ./internal/ext/... ./internal/tools/builtin/ ./internal/assembly/boot/
```

2. Commit the branch with the attribution lines the maintainer uses, push it, & open a pull request into `main` whose body follows *v0.8.0 pull request body* below.
3. Wait for CI to pass & for the maintainer to approve. Only the maintainer merges.
4. On the merged `main`, tag & push the release:

```sh
git checkout main && git pull --ff-only
git tag -a v0.8.0 -m "sift-code v0.8.0"
git push origin v0.8.0
```

5. Build the release assets from the tagged commit. The binaries take their version from `git describe`, so the tag MUST exist first:

```sh
make clean
make release-assets   # -> dist/sift-code-<os>-<arch>.tar.gz, dist/sift-code-windows-<arch>.zip, dist/SHA256SUMS
```

6. Publish the release with exactly those seven assets & the notes below:

```sh
gh release create v0.8.0 --title "sift-code v0.8.0" --notes-file <file holding the v0.8.0 notes> \
  dist/sift-code-*.tar.gz dist/sift-code-windows-*.zip dist/SHA256SUMS
```

### v0.8.0 release notes

**Hardening**

- `sift_tool` now runs its allow-listed companion CLIs inside the OS sandbox, like every other adapter.
- `tshark_inspect` never loads your personal Wireshark Lua plugins or profiles.
- `semgrep_scan` & `trivy_scan` (with `update_db`) work under the sandbox's read-only home folder.
- `volatility_inspect` works on SELinux hosts (Fedora, RHEL), so the container no longer needs the evidence relabelled.
- `suzieq_query` renders `summarize` results instead of failing to parse them.
- `sift-code nornir setup` works where uv only downloads Python on request, such as Fedora's packaged uv.

**New**

- `yara_scan` supports YARA-X (`yr`) through `engine` (`auto`, `yara`, or `yara-x`), & `doctor sift` reports `yr`.
- The TUI's `/mcp` panel has a preset picker where pressing `p` installs the read-only NetBox preset.
- `sift-code volatility pull` builds a pinned local Volatility 3 2.28.2 image from a recipe in the binary, with the base image & wheels pinned by hash.
- `make realbin` runs every adapter against its real tool, & `make release-assets` packages a release.

**Upgrade notes**

- If you never set `[sift.volatility] image`, run `sift-code volatility pull` once since the old default image was never published.
- The Volatility container now runs with SELinux label separation disabled, while network, filesystem, & privilege limits are unchanged.

### v0.8.0 pull request body

| Section | Content |
| --- | --- |
| Cause | Closes the gaps Phase 5 carried forward (unsandboxed `sift_tool`, tshark Lua plugins, no YARA-X, CLI-only presets) & runs every adapter against its real tool, which found seven defects fake binaries could not. |
| Blast radius | Sift adapters in `internal/tools/sift/`, the `/mcp` TUI panel & `GET /mcp/presets`, `nornir setup`, `volatility pull`, `doctor sift`, the Makefile, & docs. Default coding sessions & the schema budget are unchanged. |
| Neighbouring behaviours tested | Every adapter's unit tests, the `/mcp` panel's add, review, install, & Esc paths, preset install ignoring caller launch fields, credential sink registry, composition wire-byte & budget tests, & `make realbin` (14 real-tool tests). |
| Why this layer | Sandboxing & cache grants sit in `scannerHost`, which every adapter shares, & presets are served by `serve` & installed through the existing controller port, so every frontend uses one path. |

The full list of changes & what remains open is in [Phase 6 of the plan](./SIFT_CODE_PLAN.md).

## Verification

1. `gh release view v0.8.0` MUST list the seven assets: four `.tar.gz`, two `.zip`, & `SHA256SUMS`.
2. A fresh install MUST report the new version:

```sh
VERSION=v0.8.0 INSTALL_DIR="$(mktemp -d)" bash -c 'curl -fsSL https://raw.githubusercontent.com/wyn-cmd/sift-code/main/scripts/install.sh | bash && "$INSTALL_DIR/sift-code" --version'
```

3. An existing `v0.7.0` install MUST see the release with `sift-code upgrade --check`.

## Recovery

| Failure | Action |
| --- | --- |
| A gate or CI fails before the merge | Fix on the branch & amend; MUST NOT tag. |
| An asset is missing or wrong after publishing | Delete the asset with `gh release delete-asset`, rebuild with `make release-assets` from the tag, & upload again. |
| The binaries report the wrong version | The tag was missing when `make release-assets` ran: delete the release assets, check out the tag, & rebuild. |
| The release itself is broken | Mark it a pre-release or delete it with `gh release delete v0.8.0`; delete the tag only if nobody has installed it. |
